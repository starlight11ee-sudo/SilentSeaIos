import hashlib
import unittest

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


class PairSetupSRPTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
