import re
from genie.conf.base import Device
from genie.metaparser.util.exceptions import SchemaEmptyParserError
from genie.utils.config import Config

from all_seeing_eye.parser.base import Parser
from all_seeing_eye.parser.models import ParsedDevice, ParsedInterface, ParsedNeighbor
from all_seeing_eye.parser.normalize import normalize_interface_name, normalize_hostname, normalize_mac, normalize_switchport_mode, normalize_status
from all_seeing_eye.constants import OSType

REQUIRED_DEVICE_FIELDS = {"hostname", "model", "os_version"}
MAC = r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}"
NXOS_MAC_LINE = re.compile(rf"^(\S+)\s+({MAC})\s+({MAC})\s*$", re.IGNORECASE | re.MULTILINE)

class CiscoParser(Parser):
    def __init__(self, os_type: str):
        self.os_type = os_type
        self.device = Device("parser", os=os_type)
        self.device.custom.setdefault("abstraction", {})["order"] = ["os"]

    def _parse(self, commands: dict[str, str], command: str, errors: list[str]) -> dict | None:
        output = commands.get(command)
        if not output:
            errors.append(f"{command}: keine Ausgabe vorhanden")
            return None
        parsed = self.parse_command(command, output)
        if parsed is None:
            errors.append(f"{command}: Ausgabe nicht erkannt")
        return parsed

    def parse_device(self, commands: dict[str, str]) -> tuple[ParsedDevice, list[str]]:
        errors: list[str] = []
        device = ParsedDevice(vendor="cisco", os_type=self.os_type)
        parsed = self._parse(commands, "show version", errors)
        if parsed and self.os_type == OSType.NXOS:
            hardware = parsed.get("platform", {}).get("hardware", {})
            device.hostname = normalize_hostname(hardware.get("device_name"))
            device.model = hardware.get("model")
            device.os_version = parsed.get("platform", {}).get("software", {}).get("system_version")
        elif parsed:
            version = parsed.get("version", {})
            device.hostname = normalize_hostname(version.get("hostname"))
            device.model = version.get("chassis") or version.get("platform")
            device.os_version = version.get("version")

        for field in REQUIRED_DEVICE_FIELDS:
            if getattr(device, field) is None:
                errors.append(f"show version: {field} fehlt")
        return device, errors

    def parse_interfaces(self, commands: dict[str, str]) -> tuple[list[ParsedInterface], list[str]]:
        if self.os_type == OSType.NXOS:
            return self._parse_nxos_interfaces(commands)
        errors: list[str] = []
        show_interfaces, show_switchport = "show interfaces", "show interfaces switchport"
        parsed = self._parse(commands, show_interfaces, errors)
        interfaces: dict[str, ParsedInterface] = {}
        for name, data in (parsed or {}).items():
            name = normalize_interface_name(name)
            interfaces[name] = ParsedInterface(
                name=name,
                description=data.get("description"),
                ip_address=next(iter(data.get("ipv4", {})), None),
                mac_address=normalize_mac(data.get("mac_address")),
                status=normalize_status(data.get("oper_status"), data.get("enabled") is False),
            )
        output = commands.get(show_switchport)
        switchport = self.parse_command(show_switchport, output) if output else None
        for name, data in (switchport or {}).items():
            interface = interfaces.get(normalize_interface_name(name))
            if interface is None or not data.get("switchport_enable"):
                continue
            mode = data.get("operational_mode") or data.get("switchport_mode")
            interface.mode = normalize_switchport_mode(mode)
            if interface.mode == "access" and data.get("access_vlan"):
                interface.vlan = int(data["access_vlan"])

        for interface in interfaces.values():
            if interface.mode is None and interface.ip_address:
                interface.mode = "routed"
        return list(interfaces.values()), errors

    def _parse_nxos_macs(self, output: str | None) -> dict[str, str | None]:
        macs: dict[str, str | None] = {}
        if not output:
            return macs

        for match in NXOS_MAC_LINE.finditer(output):
            name = normalize_interface_name(match.group(1))
            macs[name] = normalize_mac(match.group(2))

        return macs

    def _parse_nxos_interfaces(self, commands: dict[str, str]) -> tuple[list[ParsedInterface], list[str]]:
        errors: list[str] = []
        status = self._parse(commands, "show interface status", errors) or {}
        brief = self._parse(commands, "show ip interface brief vrf all", errors) or {}
        macs = self._parse_nxos_macs(commands.get("show interface mac-address"))
        interfaces: dict[str, ParsedInterface] = {}
        for name, data in status.get("interfaces", {}).items():
            name = normalize_interface_name(name)
            description = data.get("name")
            if description == "--":
                description = None
            interface = ParsedInterface(name=name, description=description, status=normalize_status(data.get("status")), mac_address=macs.get(name))
            vlan = (data.get("vlan") or "").lower()
            if vlan in ("trunk", "routed"):
                interface.mode = vlan
            elif vlan.isdigit():
                interface.mode, interface.vlan = "access", int(vlan)
            interfaces[name] = interface
        for name, data in brief.get("interface", {}).items():
            name = normalize_interface_name(name)
            interface = interfaces.setdefault(name, ParsedInterface(name=name, mac_address=macs.get(name)))
            interface.ip_address = data.get("ip_address")
            interface.mode = interface.mode or "routed"
        return list(interfaces.values()), errors

    def parse_neighbors(self, commands: dict[str, str]) -> tuple[list[ParsedNeighbor], list[str]]:
        errors: list[str] = []
        neighbors: list[ParsedNeighbor] = []
        output = commands.get("show cdp neighbors detail")
        parsed = self.parse_command("show cdp neighbors detail", output) if output else None
        for entry in (parsed or {}).get("index", {}).values():
            if not entry.get("local_interface"):
                errors.append("CDP-Eintrag ohne lokales Interface übersprungen")
                continue
            addresses = entry.get("management_addresses") or entry.get("entry_addresses") or {}
            neighbors.append(ParsedNeighbor(
                local_interface=normalize_interface_name(entry["local_interface"]),
                method="cdp",
                remote_hostname=normalize_hostname(entry.get("device_id")),
                remote_interface=entry["port_id"] if entry.get("port_id") else None,
                remote_ip=next(iter(addresses), None)
            ))
        output = commands.get("show lldp neighbors detail")
        parsed = self.parse_command("show lldp neighbors detail", output) if output else None
        for local_name, local in (parsed or {}).get("interfaces", {}).items():
            for remote_port, port in local.get("port_id", {}).items():
                for remote_name, neighbor in port.get("neighbors", {}).items():
                    neighbors.append(ParsedNeighbor(
                        local_interface=normalize_interface_name(local_name),
                        method="lldp",
                        remote_hostname=normalize_hostname(neighbor.get("system_name") or remote_name),
                        remote_interface=remote_port,
                        remote_ip=neighbor.get("management_address")
                    ))
        if not commands.get("show cdp neighbors detail") and not commands.get("show lldp neighbors detail"):
            errors.append("Keine CDP oder LLDP Ausgabe vorhanden")
        return neighbors, errors

    def parse_command(self, command: str, output: str) -> dict | None:
        try:
            return self.device.parse(command, output=output)
        except SchemaEmptyParserError:
            return None
        except Exception:
            return None

    def parse_config(self, commands: dict[str, str]) -> tuple[dict, list[str]]:
        text = commands.get("show running-config")
        if not text:
            return {}, ["show running-config: keine Ausgabe vorhanden"]
        config = Config(text)
        config.tree()
        return config.config, []