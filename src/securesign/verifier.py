"""Offline PDF signature assessment with an explicit local trust root."""

from datetime import UTC, datetime, timedelta
from io import BytesIO
import logging
from pathlib import Path

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import KeyUsageConstraints, validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext


MAX_VERIFY_PDF_BYTES = 20 * 1024 * 1024


def _report(name: str, moment: datetime) -> dict:
    return {
        "document_name": name, "verification_time_utc": moment.isoformat(),
        "signature_present": False, "signature_count": 0, "signature_field": None,
        "digest_algorithm": None, "signature_algorithm": None,
        "document_integrity": None, "cryptographic_validity": None,
        "certificate_trust": None, "certificate_validity": None,
        "signer_subject": None, "signer_issuer": None,
        "certificate_fingerprint_sha256": None, "signature_coverage": None,
        "modification_level": None, "document_modified": None,
        "docmdp_ok": None,
        "revocation_status": "unknown_offline", "trusted_timestamp_status": "not_evaluated",
        "overall_verdict": "VERIFICATION_ERROR", "reasons": [],
    }


def verify_pdf(input_path: str | Path, trust_root_path: str | Path,
               *, moment: datetime | None = None) -> dict:
    """Check one PDF signature under a strict current-document policy."""
    moment = moment or datetime.now(UTC)
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError("Verification time must be timezone-aware UTC.")
    source = Path(input_path)
    report = _report(source.name, moment)
    try:
        root = x509.load_pem_x509_certificate(Path(trust_root_path).read_bytes())
        if (root.subject != root.issuer
                or not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
                or not isinstance(root.public_key(), rsa.RSAPublicKey)):
            raise ValueError("Explicit trust root is not a supported Root CA.")
        root.public_key().verify(root.signature, root.tbs_certificate_bytes,
                                 padding.PKCS1v15(), root.signature_hash_algorithm)
        with source.open("rb") as input_stream:
            pdf_bytes = input_stream.read(MAX_VERIFY_PDF_BYTES + 1)
        if len(pdf_bytes) > MAX_VERIFY_PDF_BYTES:
            report["overall_verdict"] = "UNSUPPORTED_DOCUMENT"
            report["reasons"].append("PDF exceeds the 20 MiB verification limit.")
            return report
        with BytesIO(pdf_bytes) as stream:
            reader = PdfFileReader(stream, strict=True)
            if reader.security_handler is not None:
                report["overall_verdict"] = "UNSUPPORTED_DOCUMENT"
                report["reasons"].append("Encrypted PDFs are unsupported.")
                return report
            signatures = reader.embedded_signatures
            report["signature_count"] = len(signatures)
            if not signatures:
                report["overall_verdict"] = "UNSIGNED"
                report["reasons"].append("No embedded PDF signature was found.")
                return report
            report["signature_present"] = True
            if len(signatures) != 1:
                report["overall_verdict"] = "UNSUPPORTED_DOCUMENT"
                report["reasons"].append("Only one embedded signature is supported.")
                return report
            embedded = signatures[0]
            report["signature_field"] = embedded.field_name
            signer_cert = x509.load_der_x509_certificate(embedded.signer_cert.dump())
            report["signer_subject"] = signer_cert.subject.rfc4514_string()
            report["signer_issuer"] = signer_cert.issuer.rfc4514_string()
            report["certificate_fingerprint_sha256"] = signer_cert.fingerprint(hashes.SHA256()).hex()
            report["certificate_validity"] = (
                root.not_valid_before_utc <= moment <= root.not_valid_after_utc
                and signer_cert.not_valid_before_utc <= moment <= signer_cert.not_valid_after_utc
            )
            trust_root = asn1_x509.Certificate.load(root.public_bytes(serialization.Encoding.DER))
            context = ValidationContext(
                trust_roots=[trust_root], moment=moment, allow_fetching=False,
                revocation_mode="soft-fail",
            )
            validator_logger = logging.getLogger("pyhanko.sign.validation.generic_cms")
            old_level = validator_logger.level
            try:
                # Expected untrusted paths should not dump library tracebacks to CLI.
                validator_logger.setLevel(logging.CRITICAL)
                status = validate_pdf_signature(
                    embedded, signer_validation_context=context,
                    key_usage_settings=KeyUsageConstraints(
                        key_usage={"non_repudiation"}, match_all_key_usages=True,
                    ),
                    skip_diff=False,
                )
            finally:
                validator_logger.setLevel(old_level)
            report["digest_algorithm"] = status.md_algorithm
            report["signature_algorithm"] = str(status.pkcs7_signature_mechanism)
            report["document_integrity"] = bool(status.intact)
            report["cryptographic_validity"] = bool(status.valid)
            report["certificate_trust"] = bool(status.trusted)
            report["signature_coverage"] = status.coverage.name
            level = status.modification_level
            report["modification_level"] = level.name if level is not None else None
            report["document_modified"] = status.coverage != SignatureCoverageLevel.ENTIRE_FILE
            report["docmdp_ok"] = bool(status.docmdp_ok)
            if not status.intact:
                report["overall_verdict"] = "INVALID_INTEGRITY"
                report["reasons"].append("Signed byte ranges failed integrity validation.")
            elif not status.valid:
                report["overall_verdict"] = "INVALID_SIGNATURE"
                report["reasons"].append("CMS signature validation failed.")
            elif not report["certificate_validity"]:
                report["overall_verdict"] = "CERTIFICATE_TIME_INVALID"
                report["reasons"].append("Root or signer certificate is invalid at verification time.")
            elif not status.trusted:
                report["overall_verdict"] = "UNTRUSTED_CERTIFICATE"
                report["reasons"].append("Signer chain is not trusted under the supplied Root CA.")
            elif status.coverage != SignatureCoverageLevel.ENTIRE_FILE or not status.docmdp_ok:
                report["overall_verdict"] = "DOCUMENT_MODIFIED"
                report["reasons"].append("The signature does not acceptably cover the current PDF.")
            else:
                report["overall_verdict"] = "ACCEPTED"
                report["reasons"].append("Single signature meets the strict offline MVP policy.")
    except (OSError, ValueError) as exc:
        report["reasons"].append("Unable to read PDF or explicit trust root.")
    except Exception:
        report["reasons"].append("PDF validation could not be completed safely.")
    return report
