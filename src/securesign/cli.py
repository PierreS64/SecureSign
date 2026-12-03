"""Local test PKI, PDF signing and offline verification CLI."""

import argparse
from getpass import getpass
import json
from pathlib import Path
import sys

from .certificates import create_test_pki, inspect_certificate, validate_output_dir
from .signer import SigningError, sign_pdf
from .verifier import verify_pdf


def _read_password(label: str, parser: argparse.ArgumentParser) -> str:
    first = getpass(f"{label} key password: ")
    second = getpass(f"Confirm {label} key password: ")
    if first != second:
        parser.error("Password confirmation does not match.")
    return first


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SecureSign educational PDF digital signatures")
    commands = parser.add_subparsers(dest="command", required=True)
    pki = commands.add_parser("pki", help="Manage the local test PKI")
    pki_commands = pki.add_subparsers(dest="pki_command", required=True)
    init = pki_commands.add_parser("init", help="Create a new two-level test PKI")
    init.add_argument("--output-dir", required=True, help="New local directory for encrypted keys and certificates")
    cert = commands.add_parser("cert", help="Inspect public certificates")
    cert_commands = cert.add_subparsers(dest="cert_command", required=True)
    inspect = cert_commands.add_parser("inspect", help="Display public X.509 details")
    inspect.add_argument("certificate", help="PEM public certificate path")
    sign = commands.add_parser("sign", help="Digitally sign one unsigned PDF")
    sign.add_argument("--input", required=True)
    sign.add_argument("--output", required=True)
    sign.add_argument("--key", required=True, help="Encrypted signer PKCS#8 PEM")
    sign.add_argument("--cert", required=True, help="Signer certificate PEM")
    sign.add_argument("--chain", required=True, help="Explicit local Root CA certificate PEM")
    verify = commands.add_parser("verify", help="Validate one PDF signature offline")
    verify.add_argument("--input", required=True)
    verify.add_argument("--trust-root", required=True, help="Explicit local Root CA certificate PEM")
    args = parser.parse_args(argv)
    if args.command == "pki":
        try:
            validate_output_dir(args.output_dir)
        except (ValueError, FileExistsError, OSError) as exc:
            parser.error(str(exc))
        root_password = _read_password("Root CA", parser)
        signer_password = _read_password("Signer", parser)
        try:
            path = create_test_pki(args.output_dir, root_password, signer_password)
        except (ValueError, FileExistsError, OSError) as exc:
            parser.error(str(exc))
        print(f"Created educational test PKI in {path}.")
        print("Private keys are encrypted PKCS#8 PEM. Keep this directory private.")
        return 0
    if args.command == "sign":
        target = Path(args.output)
        if target.exists() or target.is_symlink() or not target.parent.is_dir():
            parser.error("Output must be a new file in an existing directory.")
        password = getpass("Signer key password: ")
        try:
            output = sign_pdf(args.input, args.output, args.key, args.cert, args.chain, password)
        except SigningError as exc:
            print(f"Signing failed: {exc}", file=sys.stderr)
            return 1
        print(f"Signed PDF: {output.name}")
        return 0
    if args.command == "verify":
        report = verify_pdf(args.input, args.trust_root)
        print(json.dumps(report, indent=2))
        return 0 if report["overall_verdict"] == "ACCEPTED" else (1 if report["overall_verdict"] == "VERIFICATION_ERROR" else 3)
    try:
        details = inspect_certificate(args.certificate)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(details, indent=2))
    return 0
