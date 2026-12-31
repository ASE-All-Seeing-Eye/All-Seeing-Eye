"""ASE-69 / H1a: Falsche Zugangsdaten und nicht erreichbare Geräte werden erkannt. Netmiko wird simuliert."""
import pytest
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from all_seeing_eye.collector import collector as collector_module
from all_seeing_eye.collector.collector import ConfigCollector, ConnectionSettings
from all_seeing_eye.collector.models import Credentials
from all_seeing_eye.collector.repository import collection_status, to_target
from all_seeing_eye.database.models import Device

SETTINGS = ConnectionSettings(retries=1, retry_delay=0)


def collect(monkeypatch, vendor, os_type, error):
    """Fragt ein Gerät ab, dessen Verbindungsaufbau mit error scheitert, und zählt die Versuche."""
    attempts = []

    def connect(**params):
        attempts.append(params["device_type"])
        raise error
    monkeypatch.setattr(collector_module, "ConnectHandler", connect)
    device = Device(hostname="X", vendor=vendor, os_type=os_type, management_ip="10.0.0.1")
    result = ConfigCollector(settings=SETTINGS).collect_device(to_target(device, Credentials("automation", "falsch")))
    return result, attempts


DEVICE_TYPES = pytest.mark.parametrize("vendor, os_type, device_type", [
    ("cisco", "iosxe", "cisco_ios"), ("cisco", "nxos", "cisco_nxos"), ("fortinet", "fortios", "fortinet")])


@DEVICE_TYPES
def test_falsche_zugangsdaten_werden_erkannt(monkeypatch, vendor, os_type, device_type):
    result, attempts = collect(monkeypatch, vendor, os_type, NetmikoAuthenticationException("login failed"))
    assert result.error == "Authentifizierung fehlgeschlagen" and collection_status(result) == "failed"
    assert attempts == [device_type]                       # kein zweiter Versuch, sonst droht eine Kontosperre


@DEVICE_TYPES
def test_nicht_erreichbares_geraet_wird_erkannt(monkeypatch, vendor, os_type, device_type):
    result, attempts = collect(monkeypatch, vendor, os_type, NetmikoTimeoutException("timed out"))
    assert result.error == "Timeout: Gerät nicht erreichbar" and collection_status(result) == "failed"
    assert attempts == [device_type] * 2                   # wird einmal wiederholt
