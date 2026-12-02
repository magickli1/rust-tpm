# rust-tpm

[![CI](https://github.com/magickli1/rust-tpm/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/magickli1/rust-tpm/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage%20gate-%E2%89%A590%25-brightgreen)](https://github.com/magickli1/rust-tpm/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-rustdoc-blue)](https://magickli1.github.io/rust-tpm/)
[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue)](Cargo.toml)

`rust-tpm` is a pure-Rust TPM 2.0 host library. It provides TPM types, a command
API (`Context`), transports for a Linux TPM device or software simulators, and
event-log parsing — without linking `libtss2`. Crate-level rustdoc covers
features, how to open a TPM, modules, errors, and short examples.

## Documentation

- Docs site: https://magickli1.github.io/rust-tpm/
- API reference: https://magickli1.github.io/rust-tpm/rust_tpm/

Build API docs locally:

```sh
cargo doc --no-deps --all-features -p rust-tpm
```

## Usage

Depend on package `rust-tpm` (crate name `rust_tpm`). Create an endorsement key
(EK) and an attestation key (IAK) from TCG primary templates, then run
`TPM2_Quote` over PCR 0. The EK is decrypt-only; the Quote is signed by the IAK:

```rust
use rust_tpm::command::{Context, CreateOptions};
use rust_tpm::abstraction::identity::create_iak_ecc;
use rust_tpm::tcti::TctiNameConf;
use rust_tpm::{
    Data, HashingAlgorithm, Hierarchy, KeyHandle, PcrSelectionList,
    PrimaryTemplate, SensitiveCreate, SignatureScheme, StartupType,
};

fn create_ek_iak_and_quote(conf: &str) -> rust_tpm::Result<()> {
    let mut ctx = Context::new(conf.parse::<TctiNameConf>()?)?;
    ctx.startup(StartupType::Clear)?;

    // EK from High-Range ECC NIST P-256 (H-2).
    let _ek = ctx.create_primary(
        Hierarchy::Endorsement,
        PrimaryTemplate::EkEccNistP256H2.to_public()?,
        CreateOptions::default(),
    )?;

    // IAK (transient). Pass Some(handle) to persist across reboots.
    let (iak, _) = create_iak_ecc(&mut ctx, None)?;
    let iak_handle = KeyHandle::new(iak)?;

    let (attestation, signature) = ctx.quote(
        iak_handle,
        Data::try_from(b"nonce".to_vec())?,
        SignatureScheme::Null,
        PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0])?,
    )?;
    let _ = (attestation, signature);
    Ok(())
}

fn main() -> rust_tpm::Result<()> {
    // Linux TPM device:
    create_ek_iak_and_quote("device:/dev/tpm0")?;
    // Software TPM (swtpm on localhost:2321):
    // create_ek_iak_and_quote("swtpm:host=127.0.0.1,port=2321")?;
    Ok(())
}
```

Optional: persist the IAK at the usual handle with
`create_iak_ecc(&mut ctx, Some(rust_tpm::abstraction::identity::default_iak_persistent()))`
(or `HANDLE_IAK_PERSISTENT`). To read a manufacturer EK certificate from its
default NV slot (H-2 is `NV_EK_CERT_ECC_NIST_P256_H2`), call
`read_certificate_der`. `IdentityStorage` only bundles those default NV index +
persistent-handle pairs when you need both together.

Use `Context::with_tcti` when you already hold a transport. Other commands
follow TPM names such as `pcr_read` and `start_auth_session`. Identity and
sealing helpers are under `abstraction::identity` and `abstraction::seal`.

This repo is one Cargo package (not a workspace):

- `src/types` — TPM data types
- `src/tcti` — device / swtpm / mssim transports
- `src/command` — `Context` and TPM commands
- `src/abstraction` — capability discovery, NV reads, identity provisioning, and sealing
- `src/eventlog` — event log parsing

## Build

Requires Rust 1.92 or newer (`rust-version` / `rust-toolchain.toml`).

```sh
cargo build -p rust-tpm
```

## Contributing

- Guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Security reports: [SECURITY.md](SECURITY.md) (private disclosure)

## License

[BSD-2-Clause](LICENSE).
