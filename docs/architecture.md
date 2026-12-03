# Day 16 architecture

`securesign pki init --output-dir NEW_DIR` → CLI validates that the parent exists and the target directory does not → `getpass` obtains two passwords without command-line exposure → `key_management.generate_rsa_key` creates separate RSA-2048 keys → `certificates.generate_test_pki` builds Root and signer certificates → `verify_basic_issuance` verifies both certificate signatures and the signer key match → private keys are serialized as encrypted PKCS#8 PEM → four separate files are created exclusively in the new directory. On a write failure, the code attempts to remove files created by this invocation. This is not secure erasure.

`securesign cert inspect CERT_PEM` reads a public PEM certificate, extracts X.509 metadata and emits JSON. It does not load private keys or make a trust decision. `__main__.py` supports `python -m securesign`; installed console script uses the same `cli.main` function.

Module responsibilities: `key_management.py` handles RSA and private-key serialization; `certificates.py` handles X.509 construction, basic issuance checks, output creation and public inspection; `cli.py` handles user interaction and exit codes. Tests are isolated in temporary directories. No database, network listener or system trust-store operation exists.

Day 17 design: pyHanko will load the encrypted signer key and certificate to create an actual PDF CMS signature through its signing API. Verification will separately assess signature integrity, document changes and a chain anchored to the local test Root CA. The Day 16 `verify_basic_issuance` helper is **not** a replacement for full X.509 path validation. No `signer.py` or `verifier.py` placeholder module is created yet.
