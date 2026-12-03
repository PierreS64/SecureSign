"""Educational PKI structure, key protection and CLI boundaries."""

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from securesign import cli
from securesign.certificates import (ROOT_DAYS, SIGNER_DAYS, create_test_pki,
                                     generate_test_pki, inspect_certificate,
                                     verify_basic_issuance)
from securesign.key_management import (encrypted_private_pem, generate_rsa_key,
                                       load_encrypted_private_pem)


TEST_NOW = datetime(2026, 1, 1, tzinfo=UTC)
TEST_ROOT_PASSWORD = "synthetic-root-password"
TEST_SIGNER_PASSWORD = "synthetic-signer-password"


def test_independent_rsa_keys_and_encrypted_pkcs8():
    first, second = generate_rsa_key(), generate_rsa_key()
    assert isinstance(first, rsa.RSAPrivateKey) and first.key_size == 2048
    assert first.private_numbers() != second.private_numbers()
    pem = encrypted_private_pem(first, TEST_ROOT_PASSWORD)
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    loaded = load_encrypted_private_pem(pem, TEST_ROOT_PASSWORD)
    assert loaded.private_numbers() == first.private_numbers()
    with pytest.raises(ValueError, match="Unable to load"):
        load_encrypted_private_pem(pem, "wrong-password-123")
    with pytest.raises(ValueError, match="12 to 1024"):
        encrypted_private_pem(first, "short")


def test_root_and_signer_extensions_validity_and_issuance():
    root_key, root, signer_key, signer = generate_test_pki(TEST_NOW)
    verify_basic_issuance(root, signer, signer_key)
    assert root.subject == root.issuer == signer.issuer
    assert signer.subject != root.subject
    assert root.serial_number != signer.serial_number
    assert root.signature_hash_algorithm.name == signer.signature_hash_algorithm.name == "sha256"
    assert root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert root.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    assert not signer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    assert signer.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
    assert signer.extensions.get_extension_for_class(x509.KeyUsage).value.content_commitment
    assert not signer.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    assert root.not_valid_after_utc - root.not_valid_before_utc == timedelta(days=ROOT_DAYS)
    assert signer.not_valid_after_utc - signer.not_valid_before_utc == timedelta(days=SIGNER_DAYS)
    assert root.not_valid_before_utc <= signer.not_valid_before_utc
    assert signer.not_valid_after_utc < root.not_valid_after_utc
    assert isinstance(root_key, rsa.RSAPrivateKey)


def test_wrong_signer_key_fails_basic_issuance():
    _, root, _, signer = generate_test_pki(TEST_NOW)
    with pytest.raises(ValueError, match="does not match"):
        verify_basic_issuance(root, signer, generate_rsa_key())
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        generate_test_pki(datetime(2026, 1, 1))


def test_persisted_files_are_encrypted_and_no_overwrite(tmp_path):
    output = tmp_path / "test-pki"
    create_test_pki(output, TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD, now=TEST_NOW)
    assert sorted(path.name for path in output.iterdir()) == sorted([
        "root-key.pem", "root-cert.pem", "signer-key.pem", "signer-cert.pem"])
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in (output / "root-key.pem").read_bytes()
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in (output / "signer-key.pem").read_bytes()
    assert b"BEGIN CERTIFICATE" in (output / "signer-cert.pem").read_bytes()
    assert b"BEGIN PRIVATE KEY" not in (output / "signer-cert.pem").read_bytes()
    root = x509.load_pem_x509_certificate((output / "root-cert.pem").read_bytes())
    signer = x509.load_pem_x509_certificate((output / "signer-cert.pem").read_bytes())
    key = load_encrypted_private_pem((output / "signer-key.pem").read_bytes(), TEST_SIGNER_PASSWORD)
    verify_basic_issuance(root, signer, key)
    with pytest.raises(FileExistsError):
        create_test_pki(output, TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD)
    with pytest.raises(ValueError, match="parent"):
        create_test_pki(tmp_path / "missing" / "pki", TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD)


def test_public_inspection_and_invalid_cert(tmp_path):
    output = create_test_pki(tmp_path / "pki", TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD, now=TEST_NOW)
    details = inspect_certificate(output / "signer-cert.pem")
    assert "SecureSign Test Document Signer" in details["subject"]
    assert details["public_key_algorithm"] == "RSA"
    assert details["rsa_key_size"] == 2048
    assert details["basic_constraints"] == {"ca": False, "path_length": None}
    assert details["key_usage"]["digital_signature"]
    assert len(details["sha256_fingerprint"]) == 64
    assert details["trust_validation"] == "not performed"
    with pytest.raises(ValueError, match="Unable to read"):
        inspect_certificate(tmp_path / "missing.pem")
    malformed = tmp_path / "malformed.pem"
    malformed.write_text("not a certificate", encoding="utf-8")
    with pytest.raises(ValueError, match="Unable to read"):
        inspect_certificate(malformed)


def test_cli_init_and_inspect_no_secret_output(tmp_path, monkeypatch, capsys):
    passwords = iter([TEST_ROOT_PASSWORD, TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD, TEST_SIGNER_PASSWORD])
    monkeypatch.setattr(cli, "getpass", lambda _: next(passwords))
    output = tmp_path / "pki"
    assert cli.main(["pki", "init", "--output-dir", str(output)]) == 0
    init_output = capsys.readouterr().out
    assert TEST_ROOT_PASSWORD not in init_output and TEST_SIGNER_PASSWORD not in init_output
    assert cli.main(["cert", "inspect", str(output / "signer-cert.pem")]) == 0
    details = json.loads(capsys.readouterr().out)
    assert details["trust_validation"] == "not performed"
    assert TEST_SIGNER_PASSWORD not in json.dumps(details)


def test_cli_errors_and_help(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["--help"])
    assert error.value.code == 0
    capsys.readouterr()
    with pytest.raises(SystemExit) as error:
        cli.main(["cert", "inspect", str(tmp_path / "missing.pem")])
    assert error.value.code == 2
    assert "Unable to read" in capsys.readouterr().err
    existing = tmp_path / "existing"
    existing.mkdir()
    monkeypatch.setattr(cli, "getpass", lambda _: pytest.fail("Password prompt must not run"))
    with pytest.raises(SystemExit) as error:
        cli.main(["pki", "init", "--output-dir", str(existing)])
    assert error.value.code == 2


def test_partial_write_failure_removes_new_directory(tmp_path, monkeypatch):
    original_open = Path.open

    def fail_signer_key(path, *args, **kwargs):
        if path.name == "signer-key.pem":
            raise OSError("synthetic write failure")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_signer_key)
    target = tmp_path / "pki"
    with pytest.raises(OSError, match="synthetic write failure"):
        create_test_pki(target, TEST_ROOT_PASSWORD, TEST_SIGNER_PASSWORD, now=TEST_NOW)
    assert not target.exists()
