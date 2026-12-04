# SecureSign

SecureSign v1.0.0 is an **educational PDF digital signature application** backed by a local two-level test PKI. It addresses a concrete problem: a PDF signature image does not prove which bytes were signed or which certificate signed them. SecureSign creates a real CMS-backed signature and evaluates integrity, certificate trust, certificate time and current-document coverage separately. It is a portfolio lab, not a production signing or identity service.

## Features and stack

- Generate independent RSA-2048 Root CA and document-signer keys with SHA-256 certificates.
- Create a self-signed test Root CA and a Root-issued end-entity signer certificate.
- Configure signer `digitalSignature` and `contentCommitment` Key Usage for the installed pyHanko validation default; this does not assert legal non-repudiation.
- Persist keys only as password-encrypted PKCS#8 PEM; persist public X.509 certificates separately.
- Verify the Root and signer certificate signatures and signer key/public-key match as basic issuance checks.
- Inspect public certificate metadata without claiming trust validation.
- Reject existing output directories and use two interactive passwords; no password CLI arguments.
- Sign one unsigned PDF through pyHanko with SHA-256 and a separate, exclusively created output file.
- Verify one signature using only the explicitly selected Root CA, without network fetching.
- Emit structured JSON with separate cryptographic, trust, time and modification results.
- Reject altered signed bytes, additional revisions, multiple signatures and encrypted PDFs under the documented policy.

The verified development environment uses Python 3.12.10, cryptography 50.0.2, pyHanko 0.38.2 and pytest 9.2.0. Runtime dependencies are pinned in `pyproject.toml`; setuptools builds the `src/` package and the `securesign` console entry point. No OpenSSL application, Windows trust-store change or system certificate installation is required.

## Data flow

```text
Local test PKI: Root key -> Root certificate -> signer certificate <- signer key
Signing:       unsigned PDF + encrypted signer key + signer certificate + Root certificate
               -> password prompt -> certificate checks -> pyHanko CMS signature -> new signed PDF
Verification:  signed PDF + explicitly selected Root certificate
               -> pyHanko integrity/path/modification checks -> policy -> public JSON verdict
```

## Repository layout

- `src/securesign/`: local PKI, certificate checks, PDF signing, offline verification, and CLI.
- `tests/` and `scripts/`: synthetic regression scenarios and temporary-directory demonstrations.
- `docs/`: architecture, PKI design, security model, and historical release notes.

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

For a wheel release, run `.\.venv\Scripts\python.exe -m pip wheel --no-deps --wheel-dir dist .` and install `dist\securesign_lab-1.0.0-py3-none-any.whl` in an isolated Python 3.12 environment. The project also includes `scripts\clean_install_smoke.py`, which creates and removes a disposable environment for an installed-CLI check. It may resolve the declared dependencies from the configured package index. No `PYTHONPATH` is needed.

The output directory **must not exist**. The CLI prompts for separate Root CA and signer passwords with confirmation. Use strong unique local test passwords; do not put them in shell arguments, scripts, chat or Git. Keep the output directory private. The CLI prints paths and public certificate information, never private key content. `cert inspect` is not a trust verdict.

## Architecture and security boundary

`key_management.py` generates RSA keys and encrypts PKCS#8 bytes. `certificates.py` builds X.509 certificates, checks basic issuance, creates a new output directory and inspects public certificates. `signer.py` uses pyHanko to add one CMS signature; `verifier.py` checks the embedded signature with an explicit local Root, offline path validation and strict current-document coverage. `cli.py` handles arguments, interactive passwords and JSON results. Tests and demo use temporary directories and synthetic passwords/documents. See [architecture](docs/architecture.md), [PKI design](docs/pki-design.md), and [security model](docs/security-model.md).

The test Root CA is **not** trusted by Windows or commercial software. Verification requires the Root certificate explicitly. JSON separates document integrity, cryptographic validity, certificate trust/validity, coverage and overall verdict. The strict policy rejects later incremental revisions even if the earlier signed bytes remain intact. Offline validation disables network fetching and uses soft-fail revocation handling; `revocation_status` remains `unknown_offline`, never “not revoked”. No trusted timestamp or historical signing-time proof is provided. CRL/OCSP fetching, production identity verification and legal/commercial equivalence are outside this MVP.

Actual synthetic demo output includes:

```json
{"scenario": "valid_trusted", "overall_verdict": "ACCEPTED", "document_integrity": true, "cryptographic_validity": true, "certificate_trust": true, "signature_coverage": "ENTIRE_FILE", "revocation_status": "unknown_offline"}
```

The demo also checks `UNSIGNED`, `UNTRUSTED_CERTIFICATE`, `INVALID_INTEGRITY`, `DOCUMENT_MODIFIED` and `CERTIFICATE_TIME_INVALID` at a controlled future time. The verifier accepts only one embedded signature with intact bytes, valid CMS, a trusted certificate path, valid certificate time, `ENTIRE_FILE` coverage and acceptable DocMDP analysis. Signing reads at most 10 MiB; verification reads at most 20 MiB. Oversized files are rejected before PDF parsing. These limits reduce exposure to large inputs but do not make arbitrary malformed PDFs safe.

CLI exits: `0` for successful signing or accepted verification, `1` for signing/verification processing errors, `2` for argparse usage errors, and `3` for a completed but rejected verification. Signing requires an interactive signer password; verification does not. Existing outputs are not overwritten, and the signed PDF is separate from the original. The demo creates no persistent key/PDF artifact.

AI assistance was used for implementation and documentation. Verify all claims using the local tests and demonstrations before presenting the project.

See [release notes](docs/release-notes.md) for the local v1.0.0 test and packaging record. Possible future work includes reviewed revocation evidence, trusted timestamps, long-term validation, hardware-backed keys and multiple-signature support; none is implemented here. This release does not claim PAdES compliance or legally recognized signatures.

## License

Original SecureSign project material is licensed under the [MIT License](LICENSE), added after the local `v1.0.0` release tag. The `cryptography` and `pyHanko` dependencies retain their own licenses. Generated test keys, certificates and PDFs are not included in this repository.
