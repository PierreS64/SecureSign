"""Local test PKI and public certificate inspection CLI."""

import argparse
from getpass import getpass
import json

from .certificates import create_test_pki, inspect_certificate, validate_output_dir


def _read_password(label: str, parser: argparse.ArgumentParser) -> str:
    first = getpass(f"{label} key password: ")
    second = getpass(f"Confirm {label} key password: ")
    if first != second:
        parser.error("Password confirmation does not match.")
    return first


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SecureSign educational local PKI")
    commands = parser.add_subparsers(dest="command", required=True)
    pki = commands.add_parser("pki", help="Manage the local test PKI")
    pki_commands = pki.add_subparsers(dest="pki_command", required=True)
    init = pki_commands.add_parser("init", help="Create a new two-level test PKI")
    init.add_argument("--output-dir", required=True, help="New local directory for encrypted keys and certificates")
    cert = commands.add_parser("cert", help="Inspect public certificates")
    cert_commands = cert.add_subparsers(dest="cert_command", required=True)
    inspect = cert_commands.add_parser("inspect", help="Display public X.509 details")
    inspect.add_argument("certificate", help="PEM public certificate path")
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
    try:
        details = inspect_certificate(args.certificate)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(details, indent=2))
    return 0
