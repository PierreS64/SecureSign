# SecureSign v1.0.0 — local release notes

**Scope:** Educational PDF Digital Signature System with a Local Test PKI and offline single-signature verification. The release is a local Git/wheel checkpoint; no remote, GitHub Release or package-index publication is included.

## Implemented

- Two-level RSA-2048/SHA-256 test PKI with X.509 Root and document-signer certificates; separate encrypted PKCS#8 private keys and public certificate inspection.
- Interactive signer password; pyHanko CMS-backed PDF signing with a separate, exclusively created output file and no Root private key requirement.
- One-signature offline verification with an explicitly supplied self-signed RSA Root, no network fetching, UTC certificate-time checks, signer Key Usage constraint, integrity/trust/coverage/DocMDP reporting and strict `ENTIRE_FILE` acceptance.
- Structured public JSON and documented CLI exit codes. Signing input is capped at 10 MiB, verification input at 20 MiB.

## Final verification record

- Full source regression suite: **25 passed in 20.85s**, exit 0. The original eight Day 16 tests and six Day 17 mandatory scenarios remain present.
- Development environment `pip check`: **No broken requirements found**, exit 0. `git diff --check` and CLI help commands exited 0.
- `scripts/demo_pdf.py`: exit 0; all six expected verdicts were asserted on synthetic PDF/PKI material in a temporary directory. The table records actual report fields, not inferred values.

| Scenario | Expected = actual verdict | `document_integrity` | `cryptographic_validity` | `certificate_trust` | `certificate_validity` | `signature_coverage` | Demo passed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A: valid and trusted | `ACCEPTED` | true | true | true | true | `ENTIRE_FILE` | yes |
| B: unsigned | `UNSIGNED` | null | null | null | null | null | yes |
| C: unrelated Root | `UNTRUSTED_CERTIFICATE` | true | true | false | true | `ENTIRE_FILE` | yes |
| D: modified signed byte | `INVALID_INTEGRITY` | false | true | false | true | `ENTIRE_FILE` | yes |
| E: added incremental revision | `DOCUMENT_MODIFIED` | true | true | true | true | `ENTIRE_REVISION` | yes |
| F: signer expired at controlled future time | `CERTIFICATE_TIME_INVALID` | true | true | false | false | `ENTIRE_FILE` | yes |

The tampered PDF remained parseable; `intact=false` is a digest/ByteRange result. The CMS signature value can remain cryptographically valid while the signed document bytes fail integrity. The incremental-revision signature remains intact and cryptographically valid, but does not cover the current full file. The table reflects pyHanko results in the local test PKI, not general outcomes for every PDF. The demo invokes the verifier API; clean-install CLI smoke testing observed exit 0 for accepted verification and exit 3 for unsigned rejection.

## Packaging and clean installation

- Built with `python -m pip wheel --no-deps --wheel-dir dist .` using isolated setuptools build tooling.
- Artifact: `securesign_lab-1.0.0-py3-none-any.whl`, **13,789 bytes**.
- SHA-256: `D444D708041D7ED2F889BFB000732F7EB1FE37C1FBCB8A256ABF3583A8FA65F9`.
- Inspected all 12 wheel entries: seven package source modules plus five metadata/entry-point files. No PEM/private key, PDF, database, `.venv`, Git metadata or cache entry.
- `scripts/clean_install_smoke.py` created a disposable Python 3.12 venv, installed this wheel and declared dependencies, ran `pip check` (exit 0), and executed the installed package outside the source tree without `PYTHONPATH`. Console help exited 0; certificate inspection reported RSA-2048; CLI logic generated a local test PKI and signed a synthetic PDF (exit 0); installed console verification returned `ACCEPTED`/0 and `UNSIGNED`/3. Temporary artifacts were removed.

The checksum identifies the wheel bytes checked locally; by itself it does not authenticate the publisher.

## Security review findings

| Priority | Finding and disposition |
| --- | --- |
| Release blocker — resolved | `pyproject.toml` still declared 0.1.0. Updated to 1.0.0 and checked wheel metadata and installed package version. |
| Release blocker — resolved | Verifier previously had no raw PDF size bound; signer used a size check followed by an unbounded read. Both now use bounded reads of a stable byte snapshot before parsing; oversized-input test passes. |
| Should improve | Exclusive output creation prevents overwrite, but a partially written file may be briefly visible; cleanup is best effort and not secure erasure or atomic publication. |
| Should improve | A 20 MiB raw input cap does not bound parser CPU time or decompressed-object memory. Only synthetic/minimal PDFs were used in tests. |
| Future enhancement | Offline revocation evidence, trusted timestamp, long-term validation, HSM/USB token, complex PDF hardening, multiple-signature and enterprise trust-policy support. |

`pip check` tests dependency consistency, **not** security advisories. `pip-audit` was not installed in the project environment; no advisory audit was performed and no vulnerability-free claim is made. Runtime versions were not upgraded for this release.

## Known limits

The local Root is a test trust anchor, not a commercial CA. Verification reports `revocation_status: unknown_offline` and `trusted_timestamp_status: not_evaluated`. It cannot prove an unrevoked certificate or historical signing-time validity. Encrypted PDFs, multiple signatures and later revisions are outside the acceptance policy. There is no production identity proofing, PAdES/LTV compliance claim, legal recognition or comprehensive professional security audit. The v1.0.0 Git tag is annotated locally; no push or publication is performed.

Verification JSON exposes signer certificate subject/issuer strings, which can contain personal data in non-synthetic certificates. Handle the output as potentially sensitive metadata.
