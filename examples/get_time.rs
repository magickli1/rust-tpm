//! GetTime against a live swtpm.
//!
//! `TPM2_GetTime` signs its attestation with a restricted signing key, so this
//! example creates the TCG IAK default template first. Passing `None` for the
//! signing handle requests an unsigned attestation instead.
//!
//! Expects swtpm listening on the TCTI from `TCTI` / `TPM2TOOLS_TCTI`, or the
//! default `swtpm:host=127.0.0.1,port=2321`.
//!
//! ```sh
//! # Terminal 1 — match tests/common SwtpmInstance flags (ports 2321/2322):
//! STATE=$(mktemp -d)
//! swtpm socket --tpm2 -p 2321 --ctrl type=tcp,port=2322 \
//!   --flags not-need-init --tpmstate "dir=${STATE}" \
//!   --locality allow-set-locality
//!
//! # Terminal 2:
//! cargo run --example get_time
//! ```

include!("support/connect.rs");

use rust_tpm::command::CreateOptions;
use rust_tpm::types::AttestInfo;
use rust_tpm::{AuthHandle, Data, Hierarchy, Marshal, PrimaryTemplate, SignatureScheme};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let iak = ctx.create_primary(
        Hierarchy::Owner,
        PrimaryTemplate::IakEccNistP256.to_public()?,
        CreateOptions::default(),
    )?;

    // Signed attestation: needs a restricted signing key and endorsement auth.
    let (attestation, signature) = ctx.get_time(
        AuthHandle::Endorsement,
        Some(iak.object_handle),
        Data::try_from(b"qualifying".to_vec())?,
        SignatureScheme::Null,
    )?;
    assert!(matches!(attestation.attested(), AttestInfo::Time { .. }));
    assert!(matches!(attestation.attested(), AttestInfo::Time { time, .. } if time.time > 0));
    let signature_len = signature.to_tpm_bytes().len();
    assert!(signature_len > 0);

    // Unsigned attestation: TPM_RH_NULL signing handle.
    let (unsigned_attestation, _) = ctx.get_time(
        AuthHandle::Endorsement,
        None,
        Data::default(),
        SignatureScheme::Null,
    )?;
    assert!(matches!(
        unsigned_attestation.attested(),
        AttestInfo::Time { .. }
    ));

    ctx.flush_context(iak.object_handle)?;
    println!("get_time: signed attestation {signature_len} signature bytes");
    Ok(())
}
