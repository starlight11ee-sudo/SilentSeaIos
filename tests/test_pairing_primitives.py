import hashlib
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

from silentsea.pairing.crypto import (
    decrypt_pair_setup_data,
    encrypt_pair_setup_data,
    finish_pair_setup,
    host_pairing_info,
    hkdf_sha512,
    make_host_identity,
    sign_host_identity,
    verify_pairing_peer,
)
from silentsea.pairing.opack import decode as decode_opack
from silentsea.pairing.opack import encode as encode_opack
from silentsea.pairing.srp import G, N, PairSetupServer, _minimal, _pad, _proof
from silentsea.pairing.tlv8 import decode, encode


class TLV8Tests(unittest.TestCase):
    def test_round_trip_fragments_long_value(self):
        value = bytes(range(256)) * 3
        encoded = encode([(1, b"first"), (2, value), (3, b"")])
        self.assertEqual(decode(encoded), {1: b"first", 2: value, 3: b""})

    def test_rejects_truncated_data(self):
        with self.assertRaises(ValueError):
            decode(b"\x01\x02x")


class OPACKTests(unittest.TestCase):
    def test_round_trip_nested_values_and_extended_lengths(self):
        value = {
            "name": "SilentSea",
            "model": "Mac17,7",
            "flag": True,
            "optional": None,
            "data": b"x" * 300,
            "items": [1, False, {"nested": "value"}],
        }
        self.assertEqual(decode_opack(encode_opack(value)), value)

    def test_rejects_invalid_back_reference(self):
        with self.assertRaisesRegex(ValueError, "back-reference"):
            decode_opack(b"\xa0")


class PairSetupSRPTests(unittest.TestCase):
    def test_uses_3072_bit_group(self):
        self.assertEqual(N.bit_length(), 3072)

    def test_client_proof_verifies_and_keys_match(self):
        code = "042781"
        server = PairSetupServer(code)
        a = 0x123456789ABCDEF
        a_public = pow(G, a, N)
        b_public = int.from_bytes(server.public_value, "big")
        salt = server.salt
        digest = lambda value: hashlib.sha512(value).digest()
        x = int.from_bytes(
            digest(salt + digest(b"Pair-Setup:" + code.encode("ascii"))), "big"
        )
        multiplier = int.from_bytes(digest(_pad(N) + _pad(G)), "big")
        scrambling = int.from_bytes(digest(_pad(a_public) + _pad(b_public)), "big")
        verifier = pow(G, x, N)
        shared = pow(
            (b_public - multiplier * verifier) % N,
            a + scrambling * x,
            N,
        )
        client_key = digest(_minimal(shared))
        client_proof = _proof(salt, a_public, b_public, client_key)

        server_proof = server.verify_client(_pad(a_public), client_proof)

        self.assertEqual(server.session_key, client_key)
        self.assertEqual(
            server_proof,
            digest(_minimal(a_public) + client_proof + client_key),
        )

    def test_rejects_wrong_code_proof(self):
        server = PairSetupServer("042781")
        with self.assertRaisesRegex(ValueError, "proof did not match"):
            server.verify_client(_pad(pow(G, 17, N)), bytes(64))

    def test_pairing_code_is_six_ascii_digits(self):
        for code in ("12345", "1234567", "12ab56", "１２３４５６"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                PairSetupServer(code)


class PairingCryptoTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography missing")
    def test_pair_setup_encrypted_data_round_trip(self):
        key = b"k" * 64
        message = b"encrypted pairing test"
        encrypted = encrypt_pair_setup_data(key, message, 6)
        self.assertEqual(decrypt_pair_setup_data(key, encrypted, 6), message)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography missing")
    def test_ed25519_pairing_identity_signatures(self):
        identifier, private_seed, public_key = make_host_identity()
        session_key = b"s" * 64
        signature = sign_host_identity(
            session_key, identifier.encode(), private_seed, public_key
        )
        verify_pairing_peer(
            session_key, identifier.encode(), public_key, signature
        )
        with self.assertRaisesRegex(ValueError, "signature"):
            verify_pairing_peer(
                session_key, identifier.encode(), public_key, bytes(len(signature))
            )

    def test_hkdf_output_length_and_host_info(self):
        output = hkdf_sha512(b"key", b"salt", b"info", 42)
        self.assertEqual(len(output), 42)
        info = decode_opack(host_pairing_info("TEST-ID"))
        self.assertEqual(info["accountID"], "TEST-ID")
        self.assertEqual(len(info["altIRK"]), 16)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography missing")
    def test_pair_setup_verifies_peer_persists_key_and_builds_response(self):
        from silentsea.pairing.crypto import (
            sign_host_identity,
        )

        session_key = b"session key material" * 3
        peer_id, peer_seed, peer_public = make_host_identity()
        peer_info = encode_opack(
            {
                "name": "Test iPhone",
                "model": "iPhone",
                "altIRK": b"p" * 16,
                "remotepairing_udid": "TEST-UDID",
            }
        )
        peer_signature = sign_host_identity(
            session_key, peer_id.encode(), peer_seed, peer_public
        )
        encrypted_peer = encrypt_pair_setup_data(
            session_key,
            encode(
                [
                    (1, peer_id.encode()),
                    (3, peer_public),
                    (10, peer_signature),
                    (17, peer_info),
                ]
            ),
            5,
        )
        with tempfile.TemporaryDirectory() as directory:
            result = finish_pair_setup(
                session_key, encrypted_peer, Path(directory)
            )
            persisted = Path(directory) / "pairing.plist"
            self.assertTrue(persisted.is_file())
            self.assertEqual(os.stat(persisted).st_mode & 0o777, 0o600)
            self.assertEqual(result.pairing_record["peer_name"], "Test iPhone")
            self.assertEqual(result.pairing_record["peer_public_key"], peer_public)

            response = decode(
                decrypt_pair_setup_data(
                    session_key,
                    decode(result.encrypted_response)[5],
                    6,
                )
            )
            host_info = decode_opack(response[17])
            verify_pairing_peer(
                session_key,
                response[1],
                response[3],
                response[10],
            )
            self.assertEqual(host_info["name"], "SilentSea")


if __name__ == "__main__":
    unittest.main()
