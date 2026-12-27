"""Local TCP pair-setup host for iOS 27+ developer-mode pairing."""

from __future__ import annotations

import base64
import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any

from silentsea.pairing.announce import MdnsAnnouncer, make_response, wifi_ipv4
from silentsea.pairing.crypto import (
    finish_pair_setup,
    make_host_identity,
)
from silentsea.pairing.srp import PairSetupServer, new_pairing_code
from silentsea.pairing.tlv8 import decode as decode_tlv8
from silentsea.pairing.tlv8 import encode as encode_tlv8


_FRAME_MAGIC = b"RPPairing"
_MAX_FRAME = 64 * 1024
def _read_exact(stream: socket.socket, size: int) -> bytes:
    parts = bytearray()
    while len(parts) < size:
        chunk = stream.recv(size - len(parts))
        if not chunk:
            raise ConnectionError("Pairing connection band ho gayi.")
        parts.extend(chunk)
    return bytes(parts)


def _read_frame(stream: socket.socket) -> dict[str, Any]:
    if _read_exact(stream, len(_FRAME_MAGIC)) != _FRAME_MAGIC:
        raise ValueError("Pairing message ka header samajh nahi aaya.")
    length = struct.unpack("!H", _read_exact(stream, 2))[0]
    if not 0 < length <= _MAX_FRAME:
        raise ValueError("Pairing message ka size theek nahi.")
    try:
        message = json.loads(_read_exact(stream, length))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError("Pairing message JSON theek nahi.") from error
    if not isinstance(message, dict):
        raise ValueError("Pairing message object nahi.")
    return message


def _write_frame(stream: socket.socket, message: dict[str, Any]) -> None:
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(payload) > _MAX_FRAME:
        raise ValueError("Pairing response bohat bari hai.")
    stream.sendall(_FRAME_MAGIC + struct.pack("!H", len(payload)) + payload)


def _base_envelope(message: dict[str, Any], sequence: int) -> dict[str, Any]:
    return {"message": message, "originatedBy": "device", "sequenceNumber": sequence}


def _event_message(data: bytes) -> dict[str, Any]:
    event = {
        "pairingData": {
            "_0": {
                "data": base64.b64encode(data).decode("ascii"),
                "startNewSession": False,
                "kind": "setupManualPairing",
            }
        }
    }
    return {"plain": {"event": {"_0": event}}}


def _request_response(identifier: int, response: dict[str, Any]) -> dict[str, Any]:
    return {
        "plain": {
            "response": {
                "forRequestIdentifier": identifier,
                "_1": response,
            }
        }
    }


def _get_path(value: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _extract_handshake(message: dict[str, Any]) -> dict[str, Any]:
    for root in (message.get("message", {}), message):
        handshake = _get_path(root, "plain", "request", "_0", "handshake", "_0")
        if isinstance(handshake, dict):
            return handshake
    raise ValueError("RemotePairing handshake request nahi mila.")


def _extract_pairing_data(message: dict[str, Any]) -> bytes:
    for root in (message.get("message", {}), message):
        encoded = _get_path(
            root, "plain", "event", "_0", "pairingData", "_0", "data"
        )
        if isinstance(encoded, str):
            try:
                return base64.b64decode(encoded, validate=True)
            except ValueError as error:
                raise ValueError("Pairing TLV8 base64 theek nahi.") from error
    raise ValueError("Pairing data event nahi mila.")


class PairingHost:
    """One-attempt pairing service with status suitable for UI polling."""

    def __init__(self, pairing_directory: Path) -> None:
        self.pairing_directory = pairing_directory
        self.identifier, self.private_seed, self.public_key = make_host_identity()
        self._lock = threading.RLock()
        self._listener: socket.socket | None = None
        self._announcer: MdnsAnnouncer | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._status: dict[str, Any] = {
            "state": "starting",
            "message": "Pairing service tayyar ho rahi hai.",
            "code": None,
            "address": None,
            "port": None,
        }

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("Pairing pehle se chal rahi hai.")
            address = wifi_ipv4()
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((address, 0))
            listener.listen(2)
            listener.settimeout(1.0)
            port = listener.getsockname()[1]
            packet = make_response(self.identifier, address, port)
            goodbye = make_response(self.identifier, address, port, ttl=0)
            announcer = MdnsAnnouncer(packet, goodbye, address)
            self._listener = listener
            self._announcer = announcer
            self._set_status(
                state="discoverable",
                message="iPhone Settings mein Pair with SilentSea dhoondo.",
                address=address,
                port=port,
            )
            announcer.start()
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            listener = self._listener
            announcer = self._announcer
            thread = self._thread
        if announcer is not None:
            announcer.stop()
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self._lock:
            self._listener = None
            self._announcer = None
            self._thread = None
            self._status = {
                "state": "stopped",
                "message": "Pairing band kar di.",
                "code": None,
                "address": None,
                "port": None,
            }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def _set_status(self, **values: Any) -> None:
        with self._lock:
            self._status.update(values)

    def _serve(self) -> None:
        listener = self._listener
        if listener is None:
            return
        try:
            while not self._stop.is_set():
                try:
                    connection, _peer = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        return
                    raise
                with connection:
                    connection.settimeout(30)
                    try:
                        self._pair(connection)
                        if self.status()["state"] == "paired":
                            self._withdraw()
                            return
                    except (ConnectionError, OSError, ValueError, RuntimeError) as error:
                        self._set_status(
                            state="failed",
                            message=f"Pairing fail hui: {error}",
                            code=None,
                        )
                        self._withdraw()
                        return
        except OSError as error:
            self._set_status(
                state="failed", message=f"Pairing server error: {error}", code=None
            )

    def _pair(self, connection: socket.socket) -> None:
        hello = _read_frame(connection)
        handshake = _extract_handshake(hello)
        version = handshake.get("wireProtocolVersion")
        if not isinstance(version, int) or version < 8:
            raise ValueError("iOS ka pairing protocol version support nahi hota.")
        handshake_response = {
            "handshake": {
                "_0": {
                    "wireProtocolVersion": min(version, 26),
                    "minimumSupportedWireProtocolVersion": 8,
                    "deviceOptions": {
                        "allowsPairSetup": True,
                        "allowsPinlessPairing": False,
                        "allowsIncomingTunnelConnections": False,
                        "allowsUpgradeOfLockdownPairings": False,
                        "allowsSharingSensitiveInfo": False,
                    },
                    "peerDeviceInfo": {
                        "udid": "",
                        "deviceKVSIncludesSensitiveInfo": False,
                        "identifier": self.identifier,
                        "name": "SilentSea",
                        "model": "Mac17,7",
                    },
                }
            }
        }
        _write_frame(
            connection,
            _base_envelope(_request_response(0, handshake_response), 0),
        )
        sequence = 0
        first_event = _read_frame(connection)
        first_tlv = decode_tlv8(_extract_pairing_data(first_event))
        if first_tlv.get(6) != b"\x01":
            raise ValueError("Pair Setup ka pehla state M1 nahi.")

        code = new_pairing_code()
        srp = PairSetupServer(code)
        self._set_status(
            state="code",
            message="iPhone par code enter karo.",
            code=code,
        )
        m2 = encode_tlv8([(6, b"\x02"), (2, srp.salt), (3, srp.public_value)])
        sequence += 1
        _write_frame(connection, _base_envelope(_event_message(m2), sequence))

        third_event = _read_frame(connection)
        m3 = decode_tlv8(_extract_pairing_data(third_event))
        if m3.get(6) != b"\x03" or 3 not in m3 or 4 not in m3:
            raise ValueError("Pair Setup ka M3 message theek nahi.")
        proof = srp.verify_client(m3[3], m3[4])
        m4 = encode_tlv8([(6, b"\x04"), (4, proof)])
        sequence += 1
        _write_frame(connection, _base_envelope(_event_message(m4), sequence))

        fifth_event = _read_frame(connection)
        m5 = decode_tlv8(_extract_pairing_data(fifth_event))
        if m5.get(6) != b"\x05" or 5 not in m5:
            raise ValueError("Pair Setup ka M5 message theek nahi.")
        result = finish_pair_setup(
            srp.session_key,
            m5[5],
            self.pairing_directory,
            (self.identifier, self.private_seed, self.public_key),
        )
        sequence += 1
        _write_frame(
            connection,
            _base_envelope(_event_message(result.encrypted_response), sequence),
        )
        self._set_status(
            state="paired",
            message="iPhone pair ho gaya. Pairing key SilentSea folder mein save hai.",
            code=None,
        )

    def _withdraw(self) -> None:
        announcer = self._announcer
        listener = self._listener
        if announcer is not None:
            announcer.stop()
            self._announcer = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
            self._listener = None
