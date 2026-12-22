//! # Pure-Rust TPM 2.0 Host Stack
//!
//! This crate exposes TPM 2.0 types, commands, and TCTI transports to Rust
//! developers as a pure-Rust host stack — Part 2 structures and wire encoding, a
//! [`Context`] command API, and more Rust-tailored helpers at varying levels of
//! abstraction. It does not link or wrap `libtss2`.
//!
//! Built for typical hosted targets (for example Linux with a TPM device node, or
//! TCP to a software simulator).
//!
//! # Relevant specifications
//!
//! This library is built with insight from Trusted Computing Group specifications.
//! The specs most relevant here are:
//!
//! * the [Trusted Platform Module Library Specification, Family “2.0”, Level 00,
//!   Revision 01.59](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
//! * the [TCG TSS 2.0 TPM Command Transmission Interface (TCTI) API
//!   Specification](https://trustedcomputinggroup.org/resource/tcg-tss-2-0-tpm-command-transmission-interface-tcti-api-specification/)
//!
//! The different parts of the first spec mentioned above (henceforth called the
//! TPM2 spec) can be referenced individually throughout the documentation of this
//! crate, using their part number or name. For example,
//! [Part 1, Architecture](https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part1_Architecture_pub.pdf)
//! could be referenced as "the Architecture spec" or "part 1 of the TPM2 spec".
//!
//! The second spec mentioned above will henceforth be called the **TCTI** or
//! **TCTI API** spec.
//!
//! Some parts of the code relate to features or functionality defined in other
//! specifications (such as the
//! [Marshaling/Unmarshaling API v1, rev7
//! spec](https://trustedcomputinggroup.org/resource/tcg-tss-2-0-marshalingunmarshaling-api-specification/)),
//! and in such cases the specification should be linked and referenced in full.
//! This crate implements marshaling in Rust rather than binding that C API.
//!
//! # Code structure
//!
//! The command API returns handles, protocol values, or named groups of related
//! outputs. Use [`command::CreateOptions`] to set optional inputs to object creation.
//!
//! Layout at the crate root:
//!
//! * [`types`] — Part 2 structures and selectors (data types only)
//! * [`tcti`] — device, swtpm, and mssim backends
//! * [`command`] — Part 3 command / [`Context`] executor (`object`, `session`,
//!   `nv`, `pcr`, `attest`, `asymmetric`, …), including multi-out response
//!   product types that are not named Part 2 structures
//! * [`abstraction`] — capability discovery, NV reads, identity provisioning, and sealing
//! * [`eventlog`] — TCG, CEL, and IMA event logs
//! * [`marshal`] — `to_tpm_bytes` / `from_tpm_bytes` (re-export of [`types::marshal`])
//!
//! Layering matches the TPM Library split: Part 2 types stay under [`types`];
//! Part 3 commands and the [`Context`] API stay under [`command`]. Dependency is
//! unidirectional — [`command`] may use [`types`], but [`types`] must not depend
//! on [`command`].
//!
//! # Minimum supported Rust version (MSRV)
//!
//! We currently check with version 1.92.0 of the Rust compiler during CI builds.
//!
//! # Notes on code safety
//!
//! * thread safety is ensured by the required mutability of the [`Context`]
//!   structure within the methods implemented on it; thus, in an otherwise safe
//!   app commands cannot be dispatched in parallel for the same context; whether
//!   multithreading with multiple context objects is possible depends on the TCTI
//!   used and this is the responsibility of the crate client to establish.
//! * the `unsafe` keyword is used to denote operations that could panic, crash, or
//!   cause undefined behaviour. Whenever this is the case, the properties that need
//!   to be checked against parameters before passing them in will be stated in the
//!   documentation of the method or in a nearby `// SAFETY:` comment.
//! * `unsafe` blocks within this crate need to be documented through code comments
//!   if they are not covered by the points of trust described here.
//! * this crate is pure Rust and does not link the TSS 2.0 C libraries; platform
//!   I/O and similarly constrained helpers are the primary `unsafe` surface.
//! * methods not marked `unsafe` are trusted to behave safely, potentially
//!   returning appropriate [`Error`] values when encountering any problems.
//! * whenever `unwrap`, `expect`, `panic` or derivatives of these are used, they
//!   need to be thoroughly documented and justified — preferably `unwrap` and
//!   `expect` should never fail during normal operation.
//! * these rules can be broken in test-only code and in tests.
//! * do not log or `Display` secret material in release builds; prefer the typed
//!   APIs over dumping raw sensitive buffers.
//!
//! # Features
//!
//! Cargo features select which transports and helpers are compiled in:
//!
//! * `device` — Linux `/dev/tpm0` / `/dev/tpmrm0` (default)
//! * `swtpm` — software TPM over TCP (default)
//! * `mssim` — Microsoft simulator protocol (default)
//! * `serde` — serde support on selected types (default)
//! * `json` — JSON helpers on top of `serde`
//!
//! Integration features (`integration-swtpm`, `integration-mssim`) are for live
//! end-to-end tests only.
//!
//! # Opening a TPM
//!
//! Parse a name/conf string with [`TctiNameConf`] and pass it to [`Context::new`],
//! or wrap an already-open [`Tcti`] with [`Context::with_tcti`]. Common forms:
//!
//! * `device:/dev/tpmrm0` — hardware or CUSE TPM (needs feature `device`)
//! * `swtpm:host=127.0.0.1,port=2321` — local swtpm (needs feature `swtpm`)
//! * `mssim:host=127.0.0.1,port=2321` — Microsoft simulator (needs feature `mssim`)
//!
//! If `TCTI` or `TPM2TOOLS_TCTI` is set, [`TctiNameConf::from_environment_variable`]
//! reads that value. This library does not start `swtpm`; start the simulator first,
//! then connect.
//!
//! # Errors
//!
//! Command results use [`Error`]:
//!
//! * [`Error::InvalidInput`] — local validation or marshaling; nothing was sent
//! * [`Error::Tcti`] — transport failed before any command byte was written
//! * [`Error::Tpm`] — TPM returned a non-success response code
//! * [`Error::OutcomeUnknown`] — bytes may have reached the TPM without a complete response
//! * [`Error::ResponseUnverified`] — success RC but parse or session authentication failed
//!
//! # Examples
//!
//! Connect to a local swtpm and run `TPM2_Startup`. Start swtpm separately (see the
//! `get_random` example under `examples/`).
//!
//! ```no_run
//! use rust_tpm::{Context, StartupType, TctiNameConf};
//!
//! fn main() -> rust_tpm::Result<()> {
//!     let conf: TctiNameConf = "swtpm:host=127.0.0.1,port=2321".parse()?;
//!     let mut ctx = Context::new(conf)?;
//!     ctx.startup(StartupType::Clear)?;
//!     Ok(())
//! }
//! ```
//!
//! Hardware path (feature `device`):
//!
//! ```no_run
//! # #[cfg(feature = "device")]
//! fn main() -> rust_tpm::Result<()> {
//!     use rust_tpm::{Context, DeviceTcti, StartupType};
//!
//!     let tcti = DeviceTcti::open("/dev/tpmrm0")?;
//!     let mut ctx = Context::with_tcti(tcti);
//!     ctx.startup(StartupType::Clear)?;
//!     Ok(())
//! }
//! # #[cfg(not(feature = "device"))]
//! # fn main() {}
//! ```
//!
//! Longer flows (EK/IAK, Quote, seal/unseal) live in the repository README and
//! `examples/`.

#![warn(missing_docs)]
#![doc(html_root_url = "https://magickli1.github.io/rust-tpm")]
#![doc(html_favicon_url = "https://magickli1.github.io/rust-tpm/favicon.svg")]

/// Part 2 structures, selectors, and constants.
pub mod types;

pub mod tcti;

/// Part 3 command implementations and dispatch helpers.
pub mod command;

pub mod abstraction;

pub use abstraction::identity;
pub use abstraction::identity::IdentityKind;

/// TCG, CEL, and IMA event logs.
pub mod eventlog;

/// Wire codecs (`to_tpm_bytes` / `from_tpm_bytes`).
pub mod marshal {
    pub use crate::types::marshal::*;
    pub use crate::types::{from_tpm_bytes, to_tpm_bytes, Marshal, Unmarshal};
}

pub use command::Context;
pub use types::{from_tpm_bytes, to_tpm_bytes, Marshal, ObjectAttributes, Public, Unmarshal};

pub use command::{
    decode_response_code, with_owned_policy_session, with_pcr_policy_session,
    AcGetCapabilityResponse, AuthSession, CreateLoadedResponse, CreatePrimaryResponse,
    DecodedResponseCode, DuplicateResponse, Error, GetCapabilityResponse, HashResponse,
    MakeCredentialResponse, NvReadPublicResponse, PcrAllocateResponse, PcrReadResponse,
    PolicyTicketResponse, RcSubject, ReadPublicResponse, ResponseCode, Result, RewrapResponse,
    SequenceCompleteResponse,
};

/// Mock TCTI response builders (offline tests). Prefer [`tcti::mock::responses`].
pub use tcti::mock::responses as mock;

pub use tcti::{load as tcti_load, LoadedTcti, MockTcti, Tcti, TctiKind, TctiNameConf};

#[cfg(feature = "device")]
pub use tcti::DeviceTcti;
#[cfg(feature = "mssim")]
pub use tcti::MssimTcti;
#[cfg(feature = "swtpm")]
pub use tcti::SwtpmTcti;

pub use types::{
    AlgorithmId, ArithmeticOperation, Auth, AuthHandle, AuthTicket, CapabilityData, CapabilityType,
    ClockInfo, CreationData, CreationTicket, Data, Digest, DigestList, DigestValues, EccCurve,
    EncryptedSecret, HashingAlgorithm, Hierarchy, IdObject, KeyHandle, MaxBuffer, MaxNvBuffer,
    Name, Nonce, NvAuth, NvIndexAttributes, NvIndexHandle, NvPublic, NvPublicBuilder, ObjectHandle,
    Operand, PcrHandle, PcrSelection, PcrSelectionList, PcrSelectionListBuilder, PcrSlot,
    Persistent, PolicySession, PrimaryTemplate, Private, Provision, PublicBuilder, SavedContext,
    Sensitive, SensitiveCreate, SensitiveData, SessionHandle, SessionType, Signature,
    SignatureScheme, StartupType, SymmetricDefinition, SymmetricKey, Template,
};

#[cfg(test)]
mod tests {
    use super::{Digest, ObjectAttributes, Public};
    use crate::tcti::{LoadedTcti, TctiKind};

    #[test]
    fn facade_modules_resolve() {
        let _ = std::any::type_name::<Public>();
        let _ = std::any::type_name::<ObjectAttributes>();
        let _ = std::any::type_name::<super::Context<crate::tcti::MockTcti>>();
        let bytes = super::marshal::to_tpm_bytes(&Digest::default());
        assert!(!bytes.is_empty());
    }

    #[test]
    fn loaded_tcti_reports_feature_gates() {
        // Compiles with `--no-default-features` (empty LoadedTcti enum).
        let _ = LoadedTcti::is_compiled(TctiKind::Device);
        let _ = LoadedTcti::is_compiled(TctiKind::Swtpm);
        let _ = LoadedTcti::is_compiled(TctiKind::Mssim);
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Device),
            cfg!(feature = "device")
        );
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Swtpm),
            cfg!(feature = "swtpm")
        );
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Mssim),
            cfg!(feature = "mssim")
        );
    }
}
