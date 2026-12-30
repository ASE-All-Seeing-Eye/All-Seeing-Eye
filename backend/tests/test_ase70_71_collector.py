"""ASE-70/71: Collector erkennt abgelehnte Befehle, wartet länger auf große Konfigurationen und fragt
Nexus-Geräte mit NX-OS-Befehlen ab. Netmiko wird simuliert."""
from contextlib import contextmanager

import pytest

from all_seeing_eye.collector import collector as collector_module
from all_seeing_eye.collector.collector import ConfigCollector, vendor_of
from all_seeing_eye.collector.models import Credentials
from all_seeing_eye.collector.repository import collection_status, to_target
from all_seeing_eye.database.models import Device

CREDENTIALS = Credentials("automation", "geheim")


class FakeConnection:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def send_command(self, cmd, read_timeout=None, **kwargs):
        self.calls.append((cmd, read_timeout))
        return self.answers.get(cmd, "")

    def find_prompt(self):
        return "R1#"

    def enable(self):
        pass


def fake_device(monkeypatch, answers):
    conn = FakeConnection(answers)

    @contextmanager
    def open_connection(device, settings=None):
        yield conn
    monkeypatch.setattr(collector_module, "open_connection", open_connection)
    return conn


def target(vendor="cisco", os_type=None):
    return to_target(Device(hostname="X", vendor=vendor, os_type=os_type, management_ip="10.0.0.1"), CREDENTIALS)


@pytest.mark.parametrize("answer", [
    "                        ^\n% Invalid command at '^' marker.",                 # NX-OS
    "show interfaces\n          ^\n% Invalid input detected at '^' marker.",      # IOS
    "command parse error before 'update-nowconfig'\nCommand fail. Return code -61",  # FortiOS
])
def test_abgelehnter_befehl_ist_ein_fehler(monkeypatch, answer):
    fake_device(monkeypatch, {"show interfaces": answer})

    result = ConfigCollector().collect_device(target(), ["show interfaces"])

    raw = result.outputs["show interfaces"]
    assert raw.error.startswith("Vom Gerät abgelehnt:") and raw.config == answer   # Antwort bleibt sichtbar
    assert not result.success and collection_status(result) == "partial"


def test_ausgeschaltete_funktion_ist_kein_fehler(monkeypatch):
    fake_device(monkeypatch, {"show lldp neighbors detail": "% LLDP is not enabled"})

    result = ConfigCollector().collect_device(target(), ["show lldp neighbors detail"])

    assert result.outputs["show lldp neighbors detail"].error is None
    assert collection_status(result) == "ok"


def test_grosse_konfiguration_bekommt_mehr_zeit(monkeypatch):
    conn = fake_device(monkeypatch, {"show full-configuration": "config system global\nend"})

    ConfigCollector(read_timeout=60).collect_device(target("fortinet"), ["get system status", "show full-configuration"])

    assert dict(conn.calls) == {"get system status": 60, "show full-configuration": collector_module.SLOW_READ_TIMEOUT}


def test_nexus_wird_als_nxos_abgefragt(monkeypatch):
    conn = fake_device(monkeypatch, {})

    nexus = target("cisco", os_type="nxos")
    ConfigCollector().collect_device(nexus)

    assert nexus.device_type == "cisco_nxos" and vendor_of(nexus.device_type) == "nxos"
    sent = [cmd for cmd, _ in conn.calls]
    assert "show interface status" in sent and "show interfaces" not in sent


def test_nexus_hostname_kommt_nicht_aus_kernel_uptime(monkeypatch):
    version = "Cisco Nexus Operating System (NX-OS) Software\n  Device name: Nexus-01\nKernel uptime is 0 day(s)\n"
    fake_device(monkeypatch, {"show version": version})

    result = ConfigCollector().collect_device(target("cisco", os_type="nxos"), ["show version"])

    assert result.hostname == "Nexus-01"


def test_catalyst_und_router_bleiben_ios():
    assert target("cisco", os_type="iosxe").device_type == "cisco_ios"
    assert target("cisco").device_type == "cisco_ios"
    assert target("fortinet", os_type="fortios").device_type == "fortinet"
