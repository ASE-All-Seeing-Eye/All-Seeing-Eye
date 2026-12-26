from __future__ import annotations

import errno
import struct
import time
import ipaddress
import socket
from threading import Event

from all_seeing_eye.database import repository
from all_seeing_eye.constants import Status, Protocol, PortState
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed


MAX_TARGETS = 4096
UNREACHABLE_ERRNOS = {errno.EHOSTUNREACH, errno.ENETUNREACH}


def _check_cancelled(stop_event: Event | None) -> None:
    if stop_event is not None and stop_event.is_set():
        raise CancelledError("Scan wurde abgebrochen")


class TargetParser:

    def __init__(self, max_targets: int = MAX_TARGETS):
        if max_targets < 1:
            raise ValueError("max_targets muss mindestens 1 sein")
        self.max_targets = max_targets

    def _check_size(self, count: int) -> None:
        if count > self.max_targets:
            raise ValueError(f"Maximal {self.max_targets} Zieladressen pro Scan erlaubt.")

    def parse_job_targets(self, job_id: int) -> list[str]:

        job = repository.get_job(job_id)
        if job is None:
            raise ValueError(f"Job {job_id} existiert nicht")
        return self.parse_targets(job["target"])

    def parse_targets(self, value: str) -> list[str]:
        value = value.strip()

        if "/" in value:
            network = ipaddress.IPv4Network(value, strict=False)
            count = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
            self._check_size(count)
            return [str(address) for address in network.hosts()]

        if "-" in value:
            start_text, end_text = value.split("-", 1)
            start_ip = ipaddress.IPv4Address(start_text.strip())
            end_text = end_text.strip()

            if end_text.isascii() and end_text.isdigit():
                prefix = str(start_ip).rsplit(".", 1)[0]
                end_text = f"{prefix}.{end_text}"
            end_ip = ipaddress.IPv4Address(end_text)

            if start_ip > end_ip:
                raise ValueError("Die Start-IP darf nicht nach der End-IP liegen.")
            self._check_size(int(end_ip) - int(start_ip) + 1)
            return [
                str(ipaddress.IPv4Address(address))
                for address in range(int(start_ip), int(end_ip) + 1)
            ]

        return [str(ipaddress.IPv4Address(value))]


class DeviceProbe:

    def __init__(self, timeout: float = 1.0):
        self.timeout = timeout
        self.tcp_ports = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
                          144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
                          1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
                          5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
                          9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157]
        self.udp_ports = [53, 123, 137, 161, 1900]

    def check_tcp_port(self, ip: str, port: int) -> str:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return PortState.OPEN
        except ConnectionRefusedError:
            return "refused"
        except TimeoutError:
            return PortState.FILTERED
        except OSError as error:
            if error.errno in UNREACHABLE_ERRNOS:
                return PortState.FILTERED
            raise

    def check_tcp_ports(self, ip: str, *, stop_event: Event | None = None) -> dict[int, str]:
        result = {}
        for port in self.tcp_ports:
            _check_cancelled(stop_event)
            result[port] = self.check_tcp_port(ip, port)

        return result

    def build_udp_payload(self, port: int) -> bytes:
        if port == 53:
            return (
                b"\x12\x34\x01\x00"
                b"\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x07example\x03com\x00"
                b"\x00\x01\x00\x01"
            )

        if port == 123:
            timestamp = time.time() + 2_208_988_800
            seconds = int(timestamp)
            fraction = int((timestamp - seconds) * (1 << 32))

            return (
                    b"\x23"
                    + b"\x00" * 39
                    + struct.pack("!II", seconds & 0xFFFFFFFF, fraction)
            )

        if port == 137:
            return (
                    b"\x12\x34\x00\x00"
                    b"\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x20"
                    + b"CK"
                    + b"A" * 30
                    + b"\x00\x00\x21\x00\x01"
            )

        if port == 161:
            return bytes.fromhex(
                "30 26"
                "02 01 01"
                "04 06 70 75 62 6c 69 63"
                "a0 19"
                "02 01 01"
                "02 01 00"
                "02 01 00"
                "30 0e"
                "30 0c"
                "06 08 2b 06 01 02 01 01 01 00"
                "05 00"
            )

        if port == 1900:
            return (
                b"M-SEARCH * HTTP/1.1\r\n"
                b"HOST: 239.255.255.250:1900\r\n"
                b'MAN: "ssdp:discover"\r\n'
                b"MX: 1\r\n"
                b"ST: ssdp:all\r\n"
                b"\r\n"
            )

        raise ValueError(f"Kein UDP-Payload für Port {port} definiert")

    def check_udp_port(self, ip: str, port: int) -> str:
        payload = self.build_udp_payload(port)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            timeout = max(self.timeout, 2.0) if port == 1900 else self.timeout
            sock.settimeout(timeout)

            try:
                if port == 1900:
                    sock.sendto(payload, (ip, port))
                    deadline = time.monotonic() + timeout

                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return PortState.OPEN_FILTERED

                        sock.settimeout(remaining)
                        response, sender = sock.recvfrom(65535)
                        if (
                                sender[0] == ip
                                and response.startswith(b"HTTP/1.1 200")
                        ):
                            return PortState.OPEN
                else:
                    sock.connect((ip, port))
                    sock.send(payload)
                    response = sock.recv(65535)
                    return PortState.OPEN

            except TimeoutError:
                return PortState.OPEN_FILTERED
            except OSError as error:
                if (
                        error.errno == errno.ECONNREFUSED
                        or getattr(error, "winerror", None) in {10061, 10054}
                ):
                    return PortState.CLOSED
                if error.errno in UNREACHABLE_ERRNOS:
                    return PortState.FILTERED
                raise

    def check_udp_ports(self, ip: str, *, stop_event: Event | None = None) -> dict[int, str]:
        results = {}

        for port in self.udp_ports:
            _check_cancelled(stop_event)
            results[port] = self.check_udp_port(ip, port)

        return results


class NetworkScanner:
    def __init__(self, probe: DeviceProbe, parser: TargetParser, workers: int = 20,):
        if workers < 1:
            raise ValueError("workers muss mindestens 1 sein")

        self.probe = probe
        self.parser = parser
        self.workers = workers

    def scan(self, job_id: int) -> int:
        targets = self.parser.parse_job_targets(job_id)
        scan_id = repository.create_scan(job_id)
        stop_event = Event()
        executor = ThreadPoolExecutor(max_workers=self.workers)
        tasks = []
        try:
            for ip in targets:
                tasks.append(executor.submit(self.scan_host, scan_id, ip, stop_event=stop_event))

            for task in as_completed(tasks):
                task.result()

        except (Exception, KeyboardInterrupt):
            stop_event.set()
            for task in tasks:
                task.cancel()
            repository.finish_scan(scan_id, Status.FAILED)
            raise
        else:
            repository.finish_scan(scan_id, Status.OK)
        finally:
            executor.shutdown(wait=True, cancel_futures=True)

        return scan_id

    def scan_host(self, scan_id: int, ip: str, *, stop_event: Event | None = None) -> int | None:
        _check_cancelled(stop_event)
        tcp_results = self.probe.check_tcp_ports(ip, stop_event=stop_event)
        udp_results = self.probe.check_udp_ports(ip, stop_event=stop_event)

        tcp_answered = any(
            state in {"open", "refused"}
            for state in tcp_results.values()
        )
        udp_answered = any(
            state in {PortState.OPEN, PortState.CLOSED}
            for state in udp_results.values()
        )

        if not (tcp_answered or udp_answered):
            return None

        _check_cancelled(stop_event)
        device_id = repository.create_or_update_device(ip)

        scan_host_id = repository.add_scan_host(
            scan_id=scan_id,
            ip_address=ip,
            device_id=device_id,
        )

        for port, state in tcp_results.items():
            _check_cancelled(stop_event)
            repository.add_scan_port(
                scanhost_id=scan_host_id,
                protocol=Protocol.TCP,
                port=port,
                state=PortState.CLOSED if state == "refused" else state,
            )

        for port, state in udp_results.items():
            _check_cancelled(stop_event)
            repository.add_scan_port(
                scanhost_id=scan_host_id,
                protocol=Protocol.UDP,
                port=port,
                state=state,
            )

        return scan_host_id

def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="ASE-Job nur für den Scan starten")
    parser.add_argument("ziel", help="IPv4-Adresse, CIDR-Netz oder IP-Bereich")
    args = parser.parse_args()
    target_parser = TargetParser()
    try:
        target_parser.parse_targets(args.ziel)
    except ValueError as error:
        parser.error(str(error))

    job_id = repository.create_job(args.ziel)
    print(f"Job {job_id} gestartet. Scanziel: {args.ziel}", flush=True)

    try:
        repository.set_job_status(job_id, Status.RUNNING)
        scan_id = NetworkScanner(DeviceProbe(), target_parser).scan(job_id)
    except (Exception, KeyboardInterrupt) as error:
        meldung = str(error) or type(error).__name__
        repository.set_job_status(job_id, Status.FAILED, meldung)
        print(f"Job {job_id} fehlgeschlagen: {meldung}")
        return 1

    repository.set_job_status(job_id, Status.OK)
    print(f"Job {job_id} abgeschlossen. Scan-ID: {scan_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
