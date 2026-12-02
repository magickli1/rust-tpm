//! CreatePrimary + Create/Load + Hash/Sign/VerifySignature against a live swtpm.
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
//! cargo run --example create_sign
//! ```

use rust_tpm::{
    Data, EccCurve, HashingAlgorithm, Hierarchy, MaxBuffer, PcrSelectionList, PublicBuilder,
    Sensitive, SensitiveCreate, SignatureScheme, Template,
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
    let parent = primary.object_handle;

    let child_pub = PublicBuilder::ecc_signing(EccCurve::NistP256)?;
    ctx.test_parms(child_pub.parameters().clone())?;
    let created = ctx.create(
        parent,
        SensitiveCreate::default(),
        child_pub,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let loaded_public = created.out_public.clone();
    let loaded = ctx.load(parent, created.out_private, created.out_public)?;
    let key = loaded.object_handle;

    let hashed = ctx.hash(
        MaxBuffer::try_from(b"rust-tpm".to_vec())?,
        HashingAlgorithm::Sha256,
        Hierarchy::Null,
    )?;
    let sig = ctx.sign(
        key,
        hashed.out_hash.clone(),
        SignatureScheme::Null,
        hashed.validation,
    )?;
    let external = ctx.load_external(Sensitive::default(), loaded_public, Hierarchy::Null)?;
    ctx.verify_signature(external.object_handle, hashed.out_hash, sig)?;
    ctx.flush_context(external.object_handle)?;

    let created_loaded = ctx.create_loaded(
        parent,
        SensitiveCreate::default(),
        Template::Public(PublicBuilder::ecc_signing(EccCurve::NistP256)?),
    )?;
    assert_eq!(
        ctx.tr_get_name(created_loaded.object_handle)?,
        created_loaded.name
    );

    ctx.flush_context(created_loaded.object_handle)?;
    ctx.flush_context(key)?;
    ctx.flush_context(parent)?;
    println!("create_sign: hash/sign/verify ok");
    Ok(())
}
