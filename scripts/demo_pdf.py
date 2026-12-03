"""Temporary synthetic PDF signing and offline verification demonstration."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory

from pyhanko.pdf_utils.generic import (ArrayObject, DictionaryObject,
                                       NumberObject, StreamObject, pdf_name,
                                       pdf_string)
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.writer import PdfFileWriter

from securesign.certificates import create_test_pki
from securesign.signer import sign_pdf
from securesign.verifier import verify_pdf


def _synthetic_pdf(path: Path) -> None:
    writer = PdfFileWriter()
    content = writer.add_object(StreamObject(stream_data=b"BT (Synthetic SecureSign lab) Tj ET"))
    writer.insert_page(DictionaryObject({
        pdf_name("/Type"): pdf_name("/Page"),
        pdf_name("/MediaBox"): ArrayObject([NumberObject(0), NumberObject(0),
                                            NumberObject(300), NumberObject(400)]),
        pdf_name("/Resources"): DictionaryObject(),
        pdf_name("/Contents"): content,
    }))
    with path.open("wb") as stream:
        writer.write(stream)


def main() -> None:
    with TemporaryDirectory() as scratch:
        directory = Path(scratch)
        unsigned, signed = directory / "unsigned.pdf", directory / "signed.pdf"
        _synthetic_pdf(unsigned)
        signer_password = token_urlsafe(32)
        root = create_test_pki(directory / "pki", token_urlsafe(32), signer_password)
        unrelated = create_test_pki(directory / "unrelated-pki", token_urlsafe(32), token_urlsafe(32))
        sign_pdf(unsigned, signed, root / "signer-key.pem", root / "signer-cert.pem",
                 root / "root-cert.pem", signer_password)
        revised = directory / "revised.pdf"
        with signed.open("rb") as source, revised.open("wb") as target:
            writer = IncrementalPdfFileWriter(source)
            writer.set_info(DictionaryObject({pdf_name("/Producer"): pdf_string("Synthetic revision")}))
            writer.write(target)
        tampered = directory / "tampered.pdf"
        signed_bytes = signed.read_bytes()
        marker = b"SecureSign lab"
        if signed_bytes.count(marker) != 1:
            raise RuntimeError("Synthetic signed marker was not unique.")
        tampered.write_bytes(signed_bytes.replace(marker, b"SecureSign bad", 1))
        future = datetime.now(UTC) + timedelta(days=800)
        for label, path, anchor, expected, moment in (
            ("valid_trusted", signed, root / "root-cert.pem", "ACCEPTED", None),
            ("unsigned", unsigned, root / "root-cert.pem", "UNSIGNED", None),
            ("untrusted", signed, unrelated / "root-cert.pem", "UNTRUSTED_CERTIFICATE", None),
            ("tampered", tampered, root / "root-cert.pem", "INVALID_INTEGRITY", None),
            ("revised", revised, root / "root-cert.pem", "DOCUMENT_MODIFIED", None),
            ("expired_at_future_time", signed, root / "root-cert.pem", "CERTIFICATE_TIME_INVALID", future),
        ):
            report = verify_pdf(path, anchor, moment=moment)
            if report["overall_verdict"] != expected:
                raise RuntimeError(f"Unexpected {label} verification outcome.")
            print(json.dumps({"scenario": label, "overall_verdict": report["overall_verdict"],
                              "document_integrity": report["document_integrity"],
                              "cryptographic_validity": report["cryptographic_validity"],
                              "certificate_trust": report["certificate_trust"],
                              "certificate_validity": report["certificate_validity"],
                              "signature_coverage": report["signature_coverage"],
                              "document_modified": report["document_modified"],
                              "revocation_status": report["revocation_status"]}))
        print("Temporary synthetic documents and keys removed on exit.")


if __name__ == "__main__":
    main()
