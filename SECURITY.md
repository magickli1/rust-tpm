# Security Policy

## Supported versions

The project is pre-release. Security fixes are applied on a best-effort basis to
`main` until the first tagged release. After releases exist, this file will list
supported version ranges.

## Reporting a vulnerability

Please **do not** file public GitHub issues for security vulnerabilities.

Email: **lq1029901708@gmail.com**

You may also use GitHub
[private vulnerability reporting](https://github.com/magickli1/rust-tpm/security/advisories/new)
once it is enabled on the repository.

Include:

- Affected code path or crate (if known)
- Reproduction steps or proof of concept
- Impact assessment (confidentiality / integrity / availability)
- Whether a fix is already proposed

You should receive an acknowledgement within **7 days**. We will coordinate
disclosure after a fix is available or after agreeing that public discussion is
safe.

## Scope notes

`rust-tpm` talks to TPMs and simulators. Reports related to auth bypass, session
MAC issues, incorrect credential handling, or unsafe Rust reachable from the
public API are especially welcome. Issues that only affect third-party
simulators or OS kernel TPM drivers should be reported upstream when
appropriate.

## Session cryptography

The session layer uses RustCrypto for AES-CFB, AES-CMAC, P-256 ECDH, and
RSA-OAEP. RSA is used for public-key encryption of the session salt.
TPM-specific KDFa, KDFe, nonce handling, and parameter framing remain
in this library. Salt and derived key buffers are zeroized where the
library holds them. This library has no independent security audit.
