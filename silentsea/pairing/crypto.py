"""Cryptographic helpers for the encrypted pair-setup messages."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path
from plistlib import dump
from tempfile import NamedTemporaryFile

from silentsea.pairing.opack import encode
from silentsea.pairing.opack import decode as decode_opack
from silentsea.pairing.tlv8 import decode as decode_tlv8
from silentsea.pairing.tlv8 import encode as encode_tlv8


@dataclass(frozen=True)
class PairSetupResult:
    encrypted_response: bytes
    pairing_record: dict[str, object]


def hkdf_sha512(key_material: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * hashlib.sha512().digest_size:
        raise ValueError("Invalid HKDF output length")
    prk = hmac.new(salt, key_material, hashlib.sha512).digest()
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(
            prk, previous + info + bytes((counter,)), hashlib.sha512
        ).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def _chacha():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError as error:
        raise RuntimeError(
            "a-Shell Python mein cryptography/ChaCha20Poly1305 available nahi."
        ) from error
    return ChaCha20Poly1305


def decrypt_pair_setup_data(session_key: bytes, ciphertext: bytes, step: int) -> bytes:
    if step not in (5, 6):
        raise ValueError("Pair Setup encrypted message step 5 ya 6 hona chahiye")
    key = hkdf_sha512(
        session_key,
        b"Pair-Setup-Encrypt-Salt",
        b"Pair-Setup-Encrypt-Info",
        32,
    )
    nonce = b"\x00" * 4 + f"PS-Msg0{step}".encode("ascii")
    return _chacha()(key).decrypt(nonce, ciphertext, b"")


def encrypt_pair_setup_data(session_key: bytes, plaintext: bytes, step: int) -> bytes:
    if step not in (5, 6):
        raise ValueError("Pair Setup encrypted message step 5 ya 6 hona chahiye")
    key = hkdf_sha512(
        session_key,
        b"Pair-Setup-Encrypt-Salt",
        b"Pair-Setup-Encrypt-Info",
        32,
    )
    nonce = b"\x00" * 4 + f"PS-Msg0{step}".encode("ascii")
    return _chacha()(key).encrypt(nonce, plaintext, b"")


def verify_pairing_peer(
    session_key: bytes, identifier: bytes, public_key: bytes, signature: bytes
) -> None:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as error:
        raise RuntimeError(
            "a-Shell Python mein cryptography/Ed25519 available nahi."
        ) from error

    signing_key = hkdf_sha512(
        session_key,
        b"Pair-Setup-Accessory-Sign-Salt",
        b"Pair-Setup-Accessory-Sign-Info",
        32,
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, signing_key + identifier + public_key
        )
    except (ValueError, InvalidSignature) as error:
        raise ValueError("Pairing peer ki Ed25519 signature verify nahi hui.") from error


def make_host_identity():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as error:
        raise RuntimeError(
            "a-Shell Python mein cryptography/Ed25519 available nahi."
        ) from error

    private_key = Ed25519PrivateKey.generate()
    private_seed = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    identifier = str(uuid.uuid4()).upper()
    return identifier, private_seed, public_key


def sign_host_identity(
    session_key: bytes, identifier: bytes, private_seed: bytes, public_key: bytes
) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as error:
        raise RuntimeError(
            "a-Shell Python mein cryptography/Ed25519 available nahi."
        ) from error

    signing_key = hkdf_sha512(
        session_key,
        b"Pair-Setup-Accessory-Sign-Salt",
        b"Pair-Setup-Accessory-Sign-Info",
        32,
    )
    return Ed25519PrivateKey.from_private_bytes(private_seed).sign(
        signing_key + identifier + public_key
    )


def host_pairing_info(identifier: str, name: str = "SilentSea") -> bytes:
    return encode(
        {
            "altIRK": secrets.token_bytes(16),
            "btAddr": "11:22:33:44:55:66",
            "mac": bytes.fromhex("112233445566"),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": identifier,
            "remotepairing_udid": "",
            "model": "Mac17,7",
            "name": name,
        }
    )


def finish_pair_setup(
    session_key: bytes,
    encrypted_peer_data: bytes,
    pairing_directory: Path,
    host_identity: tuple[str, bytes, bytes] | None = None,
) -> PairSetupResult:
    """Verify the peer's final message, answer it, and persist the local key."""
    peer_tlv = decode_tlv8(decrypt_pair_setup_data(session_key, encrypted_peer_data, 5))
    required = (1, 3, 10, 17)
    if any(tag not in peer_tlv for tag in required):
        raise ValueError("Pairing peer ka encrypted message mukammal nahi.")
    peer_identifier = peer_tlv[1]
    peer_public_key = peer_tlv[3]
    verify_pairing_peer(
        session_key, peer_identifier, peer_public_key, peer_tlv[10]
    )
    peer_info = decode_opack(peer_tlv[17])
    if not isinstance(peer_info, dict):
        raise ValueError("Pairing peer ki OPACK info dictionary nahi.")

    identifier, private_seed, public_key = host_identity or make_host_identity()
    local_info = decode_opack(host_pairing_info(identifier))
    local_signature = sign_host_identity(
        session_key, identifier.encode("utf-8"), private_seed, public_key
    )
    inner_message = encode_tlv8(
        [
            (1, identifier.encode("utf-8")),
            (3, public_key),
            (10, local_signature),
            (17, encode(local_info)),
        ]
    )
    response = encode_tlv8(
        [
            (6, b"\x06"),
            (5, encrypt_pair_setup_data(session_key, inner_message, 6)),
        ]
    )

    record: dict[str, object] = {
        "public_key": public_key,
        "private_key": private_seed,
        "identifier": identifier,
        "alt_irk": local_info["altIRK"],
        "peer_udid": str(peer_info.get("remotepairing_udid", "")),
        "peer_identifier": peer_identifier.decode("utf-8", errors="strict"),
        "peer_name": str(peer_info.get("name", "iPhone")),
        "peer_model": str(peer_info.get("model", "unknown")),
        "peer_public_key": peer_public_key,
        "peer_alt_irk": peer_info.get("altIRK", b""),
    }
    pairing_directory.mkdir(parents=True, exist_ok=True)
    target = pairing_directory / "pairing.plist"
    with NamedTemporaryFile(
        mode="wb", dir=pairing_directory, prefix=".pairing-", delete=False
    ) as temporary:
        try:
            dump(record, temporary, sort_keys=True)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.chmod(temporary.name, 0o600)
        except Exception:
            os.unlink(temporary.name)
            raise
        temporary_path = Path(temporary.name)
    os.replace(temporary_path, target)
    return PairSetupResult(response, record)
