"""Planted findings for code scanners (see code-ground-truth.yaml). Not meant to be run."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def make_rsa_key():
    # PY-RSA: RSA key generation (quantum-vulnerable)
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_rsa(key, data: bytes) -> bytes:
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def ecdh_shared_secret(peer_public):
    # PY-ECDH: elliptic-curve Diffie-Hellman (quantum-vulnerable)
    private = ec.generate_private_key(ec.SECP256R1())
    return private.exchange(ec.ECDH(), peer_public)


def legacy_digest(data: bytes) -> bytes:
    # PY-MD5: broken hash (classically weak, not a quantum issue)
    import hashlib
    return hashlib.md5(data).digest()
