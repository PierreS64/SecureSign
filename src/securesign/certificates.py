"""Minimal two-level educational PKI; not a general certificate authority."""

from datetime import UTC, datetime, timedelta
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from .key_management import encrypted_private_pem, generate_rsa_key


ROOT_NAME = "SecureSign Test Root CA"
SIGNER_NAME = "SecureSign Test Document Signer"
ORGANIZATION = "SecureSign Educational Lab"
ROOT_DAYS = 3650
SIGNER_DAYS = 730
FILENAMES = ("root-key.pem", "root-cert.pem", "signer-key.pem", "signer-cert.pem")


def _name(common_name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def generate_test_pki(now: datetime | None = None):
    """Return two keys and certificates in memory with explicit UTC validity."""
    now = now or datetime.now(UTC)
    if now.tzinfo is None or now.utcoffset() != timedelta(0):
        raise ValueError("now must be timezone-aware UTC")
    start = now.replace(microsecond=0) - timedelta(minutes=5)
    root_key, signer_key = generate_rsa_key(), generate_rsa_key()
    root_name, signer_name = _name(ROOT_NAME), _name(SIGNER_NAME)
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + timedelta(days=ROOT_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    signer = (
        x509.CertificateBuilder()
        .subject_name(signer_name).issuer_name(root_name).public_key(signer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + timedelta(days=SIGNER_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(signer_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    return root_key, root, signer_key, signer


def verify_basic_issuance(root: x509.Certificate, signer: x509.Certificate,
                          signer_key: rsa.RSAPrivateKey) -> None:
    """Check signatures and key match; this is not full path/trust validation."""
    if root.subject != root.issuer or signer.issuer != root.subject:
        raise ValueError("Certificate names do not form the expected chain.")
    if not isinstance(root.public_key(), rsa.RSAPublicKey):
        raise ValueError("Expected RSA root public key.")
    try:
        root.public_key().verify(root.signature, root.tbs_certificate_bytes,
                                 padding.PKCS1v15(), root.signature_hash_algorithm)
        root.public_key().verify(signer.signature, signer.tbs_certificate_bytes,
                                 padding.PKCS1v15(), signer.signature_hash_algorithm)
    except Exception as exc:
        raise ValueError("Certificate signature verification failed.") from exc
    expected = signer_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    actual = signer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if expected != actual:
        raise ValueError("Signer key does not match its certificate.")


def validate_output_dir(output_dir: str | Path) -> Path:
    path = Path(output_dir).expanduser().absolute()
    if path.exists() or path.is_symlink():
        raise FileExistsError("Output directory already exists.")
    if not path.parent.is_dir():
        raise ValueError("Output parent directory does not exist.")
    return path


def create_test_pki(output_dir: str | Path, root_password: str,
                    signer_password: str, *, now: datetime | None = None) -> Path:
    """Generate and save encrypted keys and public certs in one new directory."""
    path = validate_output_dir(output_dir)
    root_key, root, signer_key, signer = generate_test_pki(now)
    verify_basic_issuance(root, signer, signer_key)
    payloads = (
        encrypted_private_pem(root_key, root_password),
        root.public_bytes(serialization.Encoding.PEM),
        encrypted_private_pem(signer_key, signer_password),
        signer.public_bytes(serialization.Encoding.PEM),
    )
    path.mkdir(mode=0o700)
    created = []
    try:
        for name, payload in zip(FILENAMES, payloads, strict=True):
            target = path / name
            with target.open("xb") as stream:
                created.append(target)
                stream.write(payload)
            os.chmod(target, 0o600)
    except Exception:
        for target in created:
            target.unlink(missing_ok=True)
        path.rmdir()
        raise
    return path


def inspect_certificate(path: str | Path) -> dict:
    """Return public X.509 details only; do not imply certificate trust."""
    try:
        cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError("Unable to read a PEM certificate.") from exc
    key = cert.public_key()
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        subject_id = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex()
        authority_id = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier.hex()
    except x509.ExtensionNotFound as exc:
        raise ValueError("Certificate lacks a required test-PKI extension.") from exc
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number_hex": format(cert.serial_number, "x"),
        "not_valid_before_utc": cert.not_valid_before_utc.isoformat(),
        "not_valid_after_utc": cert.not_valid_after_utc.isoformat(),
        "public_key_algorithm": "RSA" if isinstance(key, rsa.RSAPublicKey) else type(key).__name__,
        "rsa_key_size": key.key_size if isinstance(key, rsa.RSAPublicKey) else None,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "basic_constraints": {"ca": basic.ca, "path_length": basic.path_length},
        "key_usage": {"digital_signature": usage.digital_signature,
                      "content_commitment": usage.content_commitment,
                      "key_cert_sign": usage.key_cert_sign, "crl_sign": usage.crl_sign},
        "subject_key_identifier": subject_id,
        "authority_key_identifier": authority_id,
        "trust_validation": "not performed",
    }
