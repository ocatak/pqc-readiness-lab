"""Already-migrated code: should NOT be reported as quantum-vulnerable."""
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, data: bytes) -> bytes:
    # AES-256-GCM is fine against quantum attackers at 256-bit keys
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def digest(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()
