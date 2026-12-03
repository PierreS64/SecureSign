# SecureSign

SecureSign is an **educational local PKI foundation** for a future PDF digital signature application. Day 16 implements a two-level test PKI and certificate inspection. It does **not** sign or verify PDF files yet; those are Day 17 goals. A cryptographic PDF signature is different from an inserted handwritten-signature image.

## Implemented in Day 16

- Generate independent RSA-2048 Root CA and document-signer keys with SHA-256 certificates.
- Create a self-signed test Root CA and a Root-issued end-entity signer certificate.
- Configure signer `digitalSignature` and `contentCommitment` Key Usage for the installed pyHanko validation default; this does not assert legal non-repudiation.
- Persist keys only as password-encrypted PKCS#8 PEM; persist public X.509 certificates separately.
- Verify the Root and signer certificate signatures and signer key/public-key match as basic issuance checks.
- Inspect public certificate metadata without claiming trust validation.
- Reject existing output directories and use two interactive passwords; no password CLI arguments.

The installed environment uses Python 3.12.10, cryptography 50.0.2, pyHanko 0.38.2 and pytest 9.2.0. pyHanko is reserved for Day 17 PDF integration; no PDF functionality is claimed here. No OpenSSL application, Windows trust-store change or system certificate installation is required.

## Install and use

From the project directory in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\securesign.exe --help
.\.venv\Scripts\securesign.exe pki init --output-dir C:\path\to\new-test-pki
.\.venv\Scripts\securesign.exe cert inspect C:\path\to\new-test-pki\signer-cert.pem
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check
```

The output directory **must not exist**. The CLI prompts for separate Root CA and signer passwords with confirmation. Use strong unique local test passwords; do not put them in shell arguments, scripts, chat or Git. Keep the output directory private. The CLI prints paths and public certificate information, never private key content. `cert inspect` is not a trust verdict.

## Architecture and security boundary

`key_management.py` generates RSA keys and encrypts PKCS#8 bytes. `certificates.py` builds X.509 certificates, checks basic issuance, creates a new output directory and inspects public certificates. `cli.py` handles arguments, interactive passwords and controlled errors. Tests use temporary directories and synthetic passwords. See [architecture](docs/architecture.md), [PKI design](docs/pki-design.md), and [security model](docs/security-model.md).

The test Root CA is **not** trusted by Windows or commercial software. Signature math, certificate path trust, validity at a chosen time, revocation and PDF modification policy are distinct questions. Day 17 will integrate pyHanko with an explicit application-specific trust root; it will not import the test CA into the Windows Trusted Root store. CRL, OCSP, trusted timestamps and production identity verification are outside this MVP. No legal/commercial equivalence is asserted.

AI assistance was used for implementation and documentation. Verify all claims using the local tests and demonstrations before presenting the project.
