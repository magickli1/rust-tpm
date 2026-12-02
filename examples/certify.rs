//! Certify + CertifyCreation against a live swtpm.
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
//! cargo run --example certify
//! ```

use rust_tpm::types::AttestInfo;
use rust_tpm::{
    Data, EccCurve, Hierarchy, PcrSelectionList, PublicBuilder, SensitiveCreate, SignatureScheme,
};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let created = ctx.create(
        primary.object_handle,
        SensitiveCreate::default(),
        PublicBuilder::ecc_signing(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let loaded = ctx.load(
        primary.object_handle,
        created.out_private,
        created.out_public,
    )?;
    let key = loaded.object_handle;

    let certified = ctx.certify(key, Some(key), Data::default(), SignatureScheme::Null)?;
    assert!(matches!(
        certified.certify_info.attested(),
        AttestInfo::Certify { .. }
    ));
    let certified_creation = ctx.certify_creation(
        Some(key),
        key,
        Data::default(),
        created.creation_hash,
        SignatureScheme::Null,
        created.creation_ticket,
    )?;
    assert!(matches!(
        certified_creation.certify_info.attested(),
        AttestInfo::Creation { .. }
    ));

    ctx.flush_context(key)?;
    ctx.flush_context(primary.object_handle)?;
    println!("certify: certify + certify_creation ok");
    Ok(())
}
