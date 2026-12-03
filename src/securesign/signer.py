"""Single-signature PDF signing with the local educational PKI."""

from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers

from .certificates import verify_basic_issuance
from .key_management import load_encrypted_private_pem


MAX_PDF_BYTES = 10 * 1024 * 1024
FIELD_NAME = "SecureSignSignature"


class SigningError(ValueError):
    """Signing was rejected before a completed output was published."""


def sign_pdf(input_path: str | Path, output_path: str | Path, key_path: str | Path,
             cert_path: str | Path, root_path: str | Path, password: str,
             *, now: datetime | None = None) -> Path:
    """Sign one unsigned synthetic PDF; preserve input and existing output."""
    source, target = Path(input_path), Path(output_path)
    if source.resolve() == target.resolve():
        raise SigningError("Input and output must differ.")
    if target.exists() or target.is_symlink():
        raise SigningError("Output file already exists.")
    if not target.parent.is_dir():
        raise SigningError("Output parent directory does not exist.")
    try:
        with source.open("rb") as stream:
            pdf_bytes = stream.read(MAX_PDF_BYTES + 1)
        if len(pdf_bytes) > MAX_PDF_BYTES:
            raise SigningError("Input PDF exceeds the 10 MiB limit.")
        root = x509.load_pem_x509_certificate(Path(root_path).read_bytes())
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        key = load_encrypted_private_pem(Path(key_path).read_bytes(), password)
    except SigningError:
        raise
    except (OSError, ValueError) as exc:
        raise SigningError("Unable to read PDF or signer material.") from exc
    try:
        verify_basic_issuance(root, cert, key)
    except ValueError as exc:
        raise SigningError(str(exc)) from exc
    try:
        if root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is not True:
            raise SigningError("Root certificate is not a CA.")
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise SigningError("A CA certificate cannot be a document signer.")
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not (usage.digital_signature and usage.content_commitment):
            raise SigningError("Signer certificate lacks required Key Usage.")
    except x509.ExtensionNotFound as exc:
        raise SigningError("Required certificate extension is missing.") from exc
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise SigningError("Validation time must be timezone-aware.")
    if not (root.not_valid_before_utc <= moment <= root.not_valid_after_utc
            and cert.not_valid_before_utc <= moment <= cert.not_valid_after_utc):
        raise SigningError("Signer or Root certificate is outside its validity period.")
    try:
        reader = PdfFileReader(BytesIO(pdf_bytes), strict=True)
        if reader.security_handler is not None:
            raise SigningError("Encrypted PDF input is unsupported.")
        if reader.embedded_signatures:
            raise SigningError("Already-signed PDF input is unsupported.")
        cms_signer = signers.SimpleSigner.load(
            str(key_path), str(cert_path), ca_chain_files=(str(root_path),),
            key_passphrase=password.encode("utf-8"),
        )
        if cms_signer is None:
            raise SigningError("Unable to load signer material.")
        writer = IncrementalPdfFileWriter(BytesIO(pdf_bytes))
        signed_stream = signers.PdfSigner(
            signers.PdfSignatureMetadata(field_name=FIELD_NAME, md_algorithm="sha256"),
            signer=cms_signer,
        ).sign_pdf(writer)
        signed_bytes = signed_stream.getvalue()
        if len(PdfFileReader(BytesIO(signed_bytes)).embedded_signatures) != 1:
            raise SigningError("Signed PDF did not contain one embedded signature.")
    except SigningError:
        raise
    except Exception as exc:
        raise SigningError("PDF signing failed or input is unsupported.") from exc
    created = False
    try:
        with target.open("xb") as stream:
            created = True
            stream.write(signed_bytes)
    except Exception:
        if created:
            target.unlink(missing_ok=True)
        raise SigningError("Unable to write signed PDF.") from None
    return target
