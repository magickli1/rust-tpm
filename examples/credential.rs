//! MakeCredential + ActivateCredential against a live swtpm.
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
//! cargo run --example credential
//! ```

use rust_tpm::command::CreateOptions;
use rust_tpm::{Digest, EccCurve, Hierarchy, PublicBuilder};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let (private, public, _) = ctx.create(
        primary.object_handle,
        PublicBuilder::ecc_signing(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let loaded = ctx.load(primary.object_handle, private, public)?;

    let credential = Digest::try_from(&b"credential"[..])?;
    let protected = ctx.make_credential(
        primary.object_handle,
        credential.clone(),
        ctx.tr_get_name(loaded)?,
    )?;
    let recovered = ctx.activate_credential(
        loaded,
        primary.object_handle,
        protected.credential_blob,
        protected.secret,
    )?;
    assert_eq!(recovered, credential);

    ctx.flush_context(loaded)?;
    ctx.flush_context(primary.object_handle)?;
    println!("credential: activate recovered {} bytes", recovered.len());
    Ok(())
}
