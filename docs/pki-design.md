# Local educational PKI design

The two-level hierarchy is `SecureSign Test Root CA` → `SecureSign Test Document Signer`, both in organization `SecureSign Educational Lab`. No real person, employer or commercial CA identity is used. The Root is self-signed; the signer is issued by it. The Root certificate is supplied explicitly as the application-specific trust anchor during PDF verification, not installed as a Windows system trust anchor.

Both keys use independent RSA-2048 key pairs with public exponent 65537. Certificates are signed with SHA-256 using the library's RSA X.509 signing implementation. Root validity is 3650 days and signer validity is 730 days from a UTC-aware start five minutes before generation; signer expiry precedes Root expiry. Serial numbers are generated randomly by cryptography. These are educational defaults, not a production certificate policy.

| Extension | Root CA | Signer | Reason |
| --- | --- | --- | --- |
| Basic Constraints | Critical `CA=True, path_length=0` | Critical `CA=False` | Root may issue end-entity certificates only; signer cannot issue certificates. `path_length=0` excludes subordinate intermediate CAs. |
| Key Usage | Critical `keyCertSign`, `cRLSign` | Critical `digitalSignature`, `contentCommitment` | Separate certificate-issuing authority from document-signing key use. Installed pyHanko 0.38.2 defaults to requiring `non_repudiation` (the library name for contentCommitment) when a validation context is supplied; it also allows explicit `digital_signature`. The technical flag is not a legal non-repudiation guarantee. No unrelated EKU is asserted. |
| Subject Key Identifier | Noncritical, derived from each public key | Noncritical, derived from signer key | Identifies each certificate's public key. |
| Authority Key Identifier | Noncritical, derived from Root key | Noncritical, derived from Root key | Associates the issuing key with the certificate. |

PEM is Base64-armored DER. Public X.509 certificates are PEM. Private keys are encrypted PKCS#8 PEM; PKCS#8 defines a private-key container, while PKCS#12 can package keys and certificates but is not generated here. A CSR is unnecessary for this fixed local issuance path. Intermediate CA, CRL/OCSP, trusted timestamps, HSM and production identity proofing are theory/future topics.

Checking the Root self-signature and signer signature proves only that the expected private key signed those certificate bytes. It does **not** establish that the Root is trusted, the certificate is currently valid, has not been revoked, or that a PDF signature is intact. Those checks require separate validation logic and an explicit trust decision.

References: [cryptography X.509 tutorial](https://cryptography.io/en/latest/x509/tutorial/), [cryptography RSA guide](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/), [pyHanko signing guide](https://docs.pyhanko.eu/en/latest/lib-guide/signing.html).
