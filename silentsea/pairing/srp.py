"""Host-side SRP-6a for the iOS manual pairing code exchange."""

from __future__ import annotations

import hashlib
import hmac
import secrets


_GROUP_3072 = """
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB
9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718
3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33
A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7
ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A086
4D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E
208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
"""

N = int("".join(_GROUP_3072.split()), 16)
G = 5
_WIDTH = (N.bit_length() + 7) // 8
_IDENTITY = b"Pair-Setup"

if N.bit_length() != 3072:
    raise RuntimeError("Pair Setup SRP group must be exactly 3072 bits")


def _digest(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _minimal(number: int) -> bytes:
    if number < 0:
        raise ValueError("SRP values must be non-negative")
    return number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")


def _pad(number: int) -> bytes:
    if number < 0 or number > N:
        raise ValueError("SRP value is outside the group")
    return number.to_bytes(_WIDTH, "big")


def _proof(salt: bytes, a_public: int, b_public: int, session_key: bytes) -> bytes:
    h_n = _digest(_minimal(N))
    h_g = _digest(_minimal(G))
    xor = bytes(left ^ right for left, right in zip(h_n, h_g))
    return _digest(
        xor
        + _digest(_IDENTITY)
        + salt
        + _minimal(a_public)
        + _minimal(b_public)
        + session_key
    )


class PairSetupServer:
    """One-use SRP server exchange; make a fresh instance for every pairing."""

    def __init__(self, code: str) -> None:
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise ValueError("Pairing code must contain exactly six ASCII digits")
        self._code = code.encode("ascii")
        self.salt = secrets.token_bytes(16)
        self._b = secrets.randbits(256) or 1
        identity_password = _IDENTITY + b":" + self._code
        x = int.from_bytes(_digest(self.salt + _digest(identity_password)), "big")
        verifier = pow(G, x, N)
        multiplier = int.from_bytes(_digest(_pad(N) + _pad(G)), "big")
        self._b_public = (multiplier * verifier + pow(G, self._b, N)) % N
        if self._b_public == 0:
            raise RuntimeError("Failed to construct a valid SRP public value")
        self._session_key: bytes | None = None
        self._a_public: int | None = None
        self._client_proof: bytes | None = None

    @property
    def public_value(self) -> bytes:
        return _pad(self._b_public)

    def verify_client(self, public_value: bytes, proof: bytes) -> bytes:
        """Verify the peer proof and return the server proof."""
        if self._session_key is not None:
            raise RuntimeError("This SRP exchange has already completed")
        a_public = int.from_bytes(public_value, "big")
        if not 0 < a_public < N or a_public % N == 0:
            raise ValueError("Invalid SRP client public value")
        if len(proof) != hashlib.sha512().digest_size:
            raise ValueError("Invalid SRP client proof length")
        scrambling = int.from_bytes(_digest(_pad(a_public) + _pad(self._b_public)), "big")
        if scrambling == 0:
            raise ValueError("Invalid SRP scrambling parameter")

        identity_password = _IDENTITY + b":" + self._code
        x = int.from_bytes(_digest(self.salt + _digest(identity_password)), "big")
        verifier = pow(G, x, N)
        shared = pow((a_public * pow(verifier, scrambling, N)) % N, self._b, N)
        session_key = _digest(_minimal(shared))
        expected = _proof(self.salt, a_public, self._b_public, session_key)
        self._code = b""
        if not hmac.compare_digest(proof, expected):
            raise ValueError("Pairing code proof did not match")

        self._session_key = session_key
        self._a_public = a_public
        self._client_proof = proof
        return _digest(_minimal(a_public) + proof + session_key)

    @property
    def session_key(self) -> bytes:
        if self._session_key is None:
            raise RuntimeError("Client proof has not been verified")
        return self._session_key


def new_pairing_code() -> str:
    """Return a uniformly selected six-digit user pairing code."""
    return f"{secrets.randbelow(1_000_000):06d}"
