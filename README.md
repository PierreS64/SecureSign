# SecureSign

SecureSign is an **educational PDF digital signature application** backed by a local two-level test PKI. Day 16 implemented PKI and certificate inspection; Day 17 adds actual CMS-backed PDF signing and offline verification using pyHanko. A cryptographic PDF signature is different from an inserted handwritten-signature image.

## Implemented in Day 16

- Generate independent RSA-2048 Root CA and document-signer keys with SHA-256 certificates.
- Create a self-signed test Root CA and a Root-issued end-entity signer certificate.
- Configure signer `digitalSignature` and `contentCommitment` Key Usage for the installed pyHanko validation default; this does not assert legal non-repudiation.
- Persist keys only as password-encrypted PKCS#8 PEM; persist public X.509 certificates separately.
- Verify the Root and signer certificate signatures and signer key/public-key match as basic issuance checks.
- Inspect public certificate metadata without claiming trust validation.
- Reject existing output directories and use two interactive passwords; no password CLI arguments.

The installed environment uses Python 3.12.10, cryptography 50.0.2, pyHanko 0.38.2 and pytest 9.2.0. No OpenSSL application, Windows trust-store change or system certificate installation is required.

## Install and use

From the project directory in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\securesign.exe --help
.\.venv\Scripts\securesign.exe pki init --output-dir C:\path\to\new-test-pki
.\.venv\Scripts\securesign.exe cert inspect C:\path\to\new-test-pki\signer-cert.pem
.\.venv\Scripts\securesign.exe sign --input unsigned.pdf --output signed.pdf --key C:\path\to\new-test-pki\signer-key.pem --cert C:\path\to\new-test-pki\signer-cert.pem --chain C:\path\to\new-test-pki\root-cert.pem
.\.venv\Scripts\securesign.exe verify --input signed.pdf --trust-root C:\path\to\new-test-pki\root-cert.pem
.\.venv\Scripts\python.exe scripts\demo_pdf.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
```

The output directory **must not exist**. The CLI prompts for separate Root CA and signer passwords with confirmation. Use strong unique local test passwords; do not put them in shell arguments, scripts, chat or Git. Keep the output directory private. The CLI prints paths and public certificate information, never private key content. `cert inspect` is not a trust verdict.

## Architecture and security boundary

`key_management.py` generates RSA keys and encrypts PKCS#8 bytes. `certificates.py` builds X.509 certificates, checks basic issuance, creates a new output directory and inspects public certificates. `signer.py` uses pyHanko to add one CMS signature; `verifier.py` checks the embedded signature with an explicit local Root, offline path validation and strict current-document coverage. `cli.py` handles arguments, interactive passwords and JSON results. Tests and demo use temporary directories and synthetic passwords/documents. See [architecture](docs/architecture.md), [PKI design](docs/pki-design.md), and [security model](docs/security-model.md).

The test Root CA is **not** trusted by Windows or commercial software. Verification requires the Root certificate explicitly. JSON separates document integrity, cryptographic validity, certificate trust/validity, coverage and overall verdict. The strict policy rejects later incremental revisions even if the earlier signed bytes remain intact. Offline validation disables network fetching and uses soft-fail revocation handling; `revocation_status` remains `unknown_offline`, never “not revoked”. No trusted timestamp or historical signing-time proof is provided. CRL/OCSP fetching, production identity verification and legal/commercial equivalence are outside this MVP.

CLI exits: `0` for successful signing or accepted verification, `1` for signing/verification processing errors, `2` for argparse usage errors, and `3` for a completed but rejected verification. Signing requires an interactive signer password; verification does not. Existing outputs are not overwritten, and the signed PDF is separate from the original. The demo creates no persistent key/PDF artifact.

AI assistance was used for implementation and documentation. Verify all claims using the local tests and demonstrations before presenting the project.
