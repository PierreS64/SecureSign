"""RSA key generation and encrypted PKCS#8 serialization."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
        raise ValueError("Key password must contain 12 to 1024 characters.")
    if any(ord(char) < 32 for char in password):
        raise ValueError("Key password must not contain control characters.")
    return password.encode("utf-8")


def encrypted_private_pem(key: rsa.RSAPrivateKey, password: str) -> bytes:
    """Return encrypted PKCS#8 PEM; never persist an unencrypted key."""
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(_password_bytes(password)),
    )


def load_encrypted_private_pem(data: bytes, password: str) -> rsa.RSAPrivateKey:
    """Load a supported encrypted RSA key with a controlled error."""
    try:
        key = serialization.load_pem_private_key(data, password=_password_bytes(password))
    except (TypeError, ValueError) as exc:
        raise ValueError("Unable to load encrypted private key.") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Expected an RSA private key.")
    return key
