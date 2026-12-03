"""Real pyHanko PDF signing and strict offline verification scenarios."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from pyhanko.pdf_utils.generic import (ArrayObject, DictionaryObject,
                                       NumberObject, StreamObject, pdf_name,
                                       pdf_string)
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter

from securesign.certificates import create_test_pki
from securesign.cli import main
from securesign.signer import SigningError, sign_pdf
from securesign.verifier import verify_pdf


ROOT_PASS = "synthetic-root-password"
SIGNER_PASS = "synthetic-signer-password"
MARKER = b"Synthetic Example"


def make_pdf(path: Path):
    writer = PdfFileWriter()
    content = writer.add_object(StreamObject(stream_data=b"BT (" + MARKER + b") Tj ET"))
    page = DictionaryObject({
        pdf_name("/Type"): pdf_name("/Page"),
        pdf_name("/MediaBox"): ArrayObject([NumberObject(0), NumberObject(0),
                                            NumberObject(300), NumberObject(400)]),
        pdf_name("/Resources"): DictionaryObject(),
        pdf_name("/Contents"): content,
    })
    writer.insert_page(page)
    with path.open("wb") as stream:
        writer.write(stream)


@pytest.fixture
def signed_sample(tmp_path):
    unsigned = tmp_path / "unsigned.pdf"
    make_pdf(unsigned)
    root = create_test_pki(tmp_path / "pki", ROOT_PASS, SIGNER_PASS)
    before = sha256(unsigned.read_bytes()).hexdigest()
    signed = sign_pdf(unsigned, tmp_path / "signed.pdf", root / "signer-key.pem",
                      root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)
    assert sha256(unsigned.read_bytes()).hexdigest() == before
    return unsigned, signed, root


def test_valid_trusted_pdf(signed_sample):
    _, signed, root = signed_sample
    with signed.open("rb") as stream:
        assert len(PdfFileReader(stream).embedded_signatures) == 1
    report = verify_pdf(signed, root / "root-cert.pem")
    assert report["overall_verdict"] == "ACCEPTED", report
    assert report["document_integrity"] is True
    assert report["cryptographic_validity"] is True
    assert report["certificate_trust"] is True
    assert report["certificate_validity"] is True
    assert report["signature_coverage"] == "ENTIRE_FILE"
    assert report["document_modified"] is False
    assert report["revocation_status"] == "unknown_offline"


def test_unsigned_pdf_is_rejected(signed_sample):
    unsigned, _, root = signed_sample
    report = verify_pdf(unsigned, root / "root-cert.pem")
    assert report["overall_verdict"] == "UNSIGNED"
    assert report["signature_count"] == 0


def test_unrelated_root_does_not_become_trusted(signed_sample, tmp_path):
    _, signed, _ = signed_sample
    unrelated = create_test_pki(tmp_path / "other-pki", ROOT_PASS, SIGNER_PASS)
    report = verify_pdf(signed, unrelated / "root-cert.pem")
    assert report["overall_verdict"] == "UNTRUSTED_CERTIFICATE", report
    assert report["document_integrity"] is True
    assert report["cryptographic_validity"] is True
    assert report["certificate_trust"] is False


def test_modified_signed_bytes_fail_integrity(signed_sample, tmp_path):
    _, signed, root = signed_sample
    original = signed.read_bytes()
    assert original.count(MARKER) == 1
    altered = original.replace(MARKER, b"Synthetic Changed", 1)
    modified = tmp_path / "tampered.pdf"
    modified.write_bytes(altered)
    with modified.open("rb") as stream:
        assert len(PdfFileReader(stream).embedded_signatures) == 1
    report = verify_pdf(modified, root / "root-cert.pem")
    assert report["overall_verdict"] == "INVALID_INTEGRITY", report
    assert report["document_integrity"] is False


def test_incremental_revision_is_rejected_even_if_signature_intact(signed_sample, tmp_path):
    _, signed, root = signed_sample
    revised = tmp_path / "revised.pdf"
    with signed.open("rb") as source, revised.open("wb") as output:
        writer = IncrementalPdfFileWriter(source)
        writer.set_info(DictionaryObject({pdf_name("/Producer"): pdf_string("Synthetic revision")}))
        writer.write(output)
    report = verify_pdf(revised, root / "root-cert.pem")
    assert report["overall_verdict"] == "DOCUMENT_MODIFIED", report
    assert report["document_integrity"] is True
    assert report["cryptographic_validity"] is True
    assert report["signature_coverage"] != "ENTIRE_FILE"
    assert report["document_modified"] is True


def test_certificate_expired_at_explicit_verification_time(signed_sample):
    _, signed, root = signed_sample
    report = verify_pdf(signed, root / "root-cert.pem",
                        moment=datetime.now(UTC) + timedelta(days=800))
    assert report["overall_verdict"] == "CERTIFICATE_TIME_INVALID", report
    assert report["certificate_validity"] is False


def test_signing_rejects_wrong_password_and_existing_output(signed_sample, tmp_path):
    unsigned, signed, root = signed_sample
    with pytest.raises(SigningError, match="Unable to read"):
        sign_pdf(unsigned, tmp_path / "bad.pdf", root / "signer-key.pem",
                 root / "signer-cert.pem", root / "root-cert.pem", "wrong-password-123")
    assert not (tmp_path / "bad.pdf").exists()
    original = signed.read_bytes()
    with pytest.raises(SigningError, match="already exists"):
        sign_pdf(unsigned, signed, root / "signer-key.pem",
                 root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)
    assert signed.read_bytes() == original
    with pytest.raises(SigningError, match="must differ"):
        sign_pdf(unsigned, unsigned, root / "signer-key.pem",
                 root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)


def test_signing_rejects_invalid_and_already_signed_inputs(signed_sample, tmp_path):
    unsigned, signed, root = signed_sample
    invalid = tmp_path / "invalid.pdf"
    invalid.write_bytes(b"not a PDF")
    for source in (invalid, signed, tmp_path / "missing.pdf"):
        with pytest.raises(SigningError):
            sign_pdf(source, tmp_path / f"{source.stem}-out.pdf", root / "signer-key.pem",
                     root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)
    assert unsigned.exists()


def test_cli_verification_exit_codes(signed_sample, capsys):
    unsigned, signed, root = signed_sample
    assert main(["verify", "--input", str(signed), "--trust-root", str(root / "root-cert.pem")]) == 0
    assert '"overall_verdict": "ACCEPTED"' in capsys.readouterr().out
    assert main(["verify", "--input", str(unsigned), "--trust-root", str(root / "root-cert.pem")]) == 3
    assert '"overall_verdict": "UNSIGNED"' in capsys.readouterr().out


def test_signer_certificate_is_not_accepted_as_trust_root(signed_sample):
    _, signed, pki = signed_sample
    report = verify_pdf(signed, pki / "signer-cert.pem")
    assert report["overall_verdict"] == "VERIFICATION_ERROR"
    assert report["certificate_trust"] is None


def test_signing_rejects_mismatched_key_and_cli_password_is_not_printed(signed_sample, tmp_path, monkeypatch, capsys):
    unsigned, _, root = signed_sample
    other = create_test_pki(tmp_path / "other", ROOT_PASS, SIGNER_PASS)
    with pytest.raises(SigningError, match="does not match"):
        sign_pdf(unsigned, tmp_path / "mismatch.pdf", other / "signer-key.pem",
                 root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)
    assert not (tmp_path / "mismatch.pdf").exists()
    monkeypatch.setattr("securesign.cli.getpass", lambda _: SIGNER_PASS)
    assert main(["sign", "--input", str(unsigned), "--output", str(tmp_path / "cli-signed.pdf"),
                 "--key", str(root / "signer-key.pem"), "--cert", str(root / "signer-cert.pem"),
                 "--chain", str(root / "root-cert.pem")]) == 0
    assert SIGNER_PASS not in capsys.readouterr().out


def test_signing_removes_only_its_partial_output_after_write_failure(signed_sample, tmp_path, monkeypatch):
    unsigned, signed, root = signed_sample
    target = tmp_path / "partial.pdf"
    original = signed.read_bytes()
    real_open = Path.open

    class FailingOutput:
        def __enter__(self):
            self.stream = real_open(target, "xb")
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.stream.close()

        def write(self, data):
            self.stream.write(data[:32])
            raise OSError("synthetic write failure")

    def fail_target_open(path, mode="r", *args, **kwargs):
        if path == target and mode == "xb":
            return FailingOutput()
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_target_open)
    with pytest.raises(SigningError, match="Unable to write signed PDF"):
        sign_pdf(unsigned, target, root / "signer-key.pem",
                 root / "signer-cert.pem", root / "root-cert.pem", SIGNER_PASS)
    assert not target.exists()
    assert signed.read_bytes() == original
