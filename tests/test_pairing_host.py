import base64
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from silentsea.pairing.announce import make_response
from silentsea.pairing.host import (
    PairingHost,
    _event_message,
    _extract_handshake,
    _extract_pairing_data,
    _read_frame,
    _write_frame,
)
from silentsea.pairing.tlv8 import decode, encode


class PairingAnnouncementTests(unittest.TestCase):
    def test_makes_local_dns_response_with_service_records(self):
        packet = make_response("TEST-ID", "192.168.1.7", 54321)
        self.assertEqual(packet[:6], b"\x00\x00\x84\x00\x00\x00")
        self.assertEqual(int.from_bytes(packet[6:8], "big"), 4)
        self.assertIn(b"_remotepairing-pairable-host", packet)
        self.assertIn(bytes((192, 168, 1, 7)), packet)
        self.assertIn(b"name=SilentSea", packet)


class PairingTransportTests(unittest.TestCase):
    def test_pairing_frame_round_trip(self):
        left, right = socket.socketpair()
        try:
            message = {"message": {"plain": {"request": {"_0": "hello"}}}}
            _write_frame(left, message)
            self.assertEqual(_read_frame(right), message)
        finally:
            left.close()
            right.close()

    def test_reads_handshake_and_pair_setup_data(self):
        hello = {
            "message": {
                "plain": {
                    "request": {"_0": {"handshake": {"_0": {"wireProtocolVersion": 26}}}}
                }
            }
        }
        self.assertEqual(_extract_handshake(hello)["wireProtocolVersion"], 26)
        event = _event_message(encode([(6, b"\x01")]))
        self.assertEqual(_extract_pairing_data(event), encode([(6, b"\x01")]))

    def test_pair_setup_exchange_sends_all_stages(self):
        class FakeSrp:
            salt = b"salt"
            public_value = b"server public"
            session_key = b"session key"

            def __init__(self, _code):
                return None

            def verify_client(self, public_value, proof):
                if public_value != b"client public" or proof != b"client proof":
                    raise ValueError("bad proof")
                return b"server proof"

        host_identity = ("HOST-ID", b"h" * 32, b"p" * 32)
        with tempfile.TemporaryDirectory() as directory:
            host = PairingHost.__new__(PairingHost)
            host.pairing_directory = Path(directory)
            host.identifier, host.private_seed, host.public_key = host_identity
            host._lock = threading.RLock()
            host._status = {"state": "discoverable", "code": None}

            client, server = socket.socketpair()
            failures = []
            srp_patch = patch("silentsea.pairing.host.PairSetupServer", FakeSrp)
            identity_patch = patch(
                "silentsea.pairing.host.make_host_identity",
                return_value=host_identity,
            )
            srp_patch.start()
            identity_patch.start()

            def pair():
                try:
                    host._pair(server)
                except Exception as error:
                    failures.append(error)
                finally:
                    server.close()

            thread = threading.Thread(target=pair)
            thread.start()
            try:
                _write_frame(
                    client,
                    {
                        "message": {
                            "plain": {
                                "request": {
                                    "_0": {
                                        "handshake": {
                                            "_0": {"wireProtocolVersion": 26}
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
                self.assertIn("response", _read_frame(client)["message"]["plain"])
                _write_frame(
                    client,
                    {
                        "message": {
                            "plain": {
                                "event": {
                                    "_0": {
                                        "pairingData": {
                                            "_0": {
                                                "data": base64.b64encode(
                                                    encode([(6, b"\x01")])
                                                ).decode(),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
                m2 = decode(_extract_pairing_data(_read_frame(client)))
                self.assertEqual(m2[6], b"\x02")
                self.assertEqual(m2[2], b"salt")
                self.assertEqual(host.status()["state"], "code")

                _write_frame(
                    client,
                    _event_message(encode([(6, b"\x03"), (3, b"client public"), (4, b"client proof")])),
                )
                m4 = decode(_extract_pairing_data(_read_frame(client)))
                self.assertEqual(m4[6], b"\x04")
                self.assertEqual(m4[4], b"server proof")

                with patch(
                    "silentsea.pairing.host.finish_pair_setup",
                    return_value=SimpleNamespace(
                        encrypted_response=encode([(6, b"\x06"), (5, b"encrypted M6")])
                    ),
                ):
                    _write_frame(
                        client,
                        _event_message(encode([(6, b"\x05"), (5, b"encrypted M5")])),
                    )
                    m6 = decode(_extract_pairing_data(_read_frame(client)))
                    self.assertEqual(m6[6], b"\x06")
                    self.assertEqual(m6[5], b"encrypted M6")
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(failures, [])
                self.assertEqual(host.status()["state"], "paired")
            finally:
                client.close()
                if thread.is_alive():
                    server.close()
                    thread.join(timeout=2)
                srp_patch.stop()
                identity_patch.stop()


if __name__ == "__main__":
    unittest.main()
