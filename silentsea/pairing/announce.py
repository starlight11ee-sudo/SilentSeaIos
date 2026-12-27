"""Minimal unicast mDNS records for local iOS pairing discovery."""

from __future__ import annotations

import ipaddress
import socket
import struct
import subprocess
import re
import threading
import time


SERVICE = "_remotepairing-pairable-host._tcp.local."
_INTERFACE = re.compile(r"^(en[0-9]+):", re.MULTILINE)
_IPV4 = re.compile(r"^\s+inet\s+([0-9.]+)", re.MULTILINE)


def _dns_name(name: str) -> bytes:
    result = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        if len(encoded) > 63:
            raise ValueError("DNS label is too long")
        result.append(len(encoded))
        result.extend(encoded)
    result.append(0)
    return bytes(result)


def _record(name: str, kind: int, data: bytes, ttl: int = 120) -> bytes:
    return (
        _dns_name(name)
        + struct.pack("!HHIH", kind, 0x8001, ttl, len(data))
        + data
    )


def make_response(
    identifier: str, address: str, port: int, ttl: int = 120
) -> bytes:
    instance = f"SilentSea-{identifier}.{SERVICE}"
    host = f"silentsea-{identifier}.local."
    address_bytes = ipaddress.IPv4Address(address).packed
    txt_values = (
        b"name=SilentSea",
        b"model=Mac17,7",
        f"identifier={identifier}".encode("ascii"),
        b"accountID=" + identifier.encode("ascii"),
        b"remotepairing_udid=",
    )
    txt = b"".join(bytes((len(value),)) + value for value in txt_values)
    answers = [
        _record(SERVICE, 12, _dns_name(instance), ttl),
        _record(instance, 33, struct.pack("!HHH", 0, 0, port) + _dns_name(host), ttl),
        _record(instance, 16, txt, ttl),
        _record(host, 1, address_bytes, ttl),
    ]
    return struct.pack("!HHHHHH", 0, 0x8400, 0, len(answers), 0, 0) + b"".join(answers)


def wifi_ipv4() -> str:
    """Choose an en* Wi-Fi IPv4 address where a-Shell exposes ifconfig."""
    try:
        result = subprocess.run(
            ["ifconfig"], capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.SubprocessError):
        result = None
    if result is not None and result.returncode == 0:
        for match in _INTERFACE.finditer(result.stdout):
            end = _INTERFACE.search(result.stdout, match.end())
            block = result.stdout[match.end() : end.start() if end else None]
            address = _IPV4.search(block)
            if address and not address.group(1).startswith("169.254."):
                return address.group(1)

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
    except OSError as error:
        raise RuntimeError(
            "Wi-Fi IPv4 address nahi mili. Wi-Fi connect karke dobara try karo."
        ) from error
    finally:
        probe.close()
    if address.startswith("127.") or address.startswith("169.254."):
        raise RuntimeError("Wi-Fi par valid IPv4 address nahi mila.")
    return address


class MdnsAnnouncer:
    def __init__(self, packet: bytes, goodbye_packet: bytes, address: str) -> None:
        self.packet = packet
        self.goodbye_packet = goodbye_packet
        self.address = address
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("mDNS announcer pehle se chal raha hai.")
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        goodbye = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            goodbye.sendto(self.goodbye_packet, (self.address, 5353))
        except OSError:
            pass
        finally:
            goodbye.close()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError:
                pass
            next_send = 0.0
            count = 0
            while not self._stop.is_set():
                now = time.monotonic()
                if now >= next_send:
                    for destination in (self.address,):
                        try:
                            sock.sendto(self.packet, (destination, 5353))
                        except OSError:
                            continue
                    count += 1
                    next_send = now + (1.0 if count < 30 else 3.0)
                self._stop.wait(max(0.05, next_send - time.monotonic()))
        finally:
            sock.close()
