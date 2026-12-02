//! Clear against a live swtpm.
//!
//! `TPM2_Clear` requires lockout or platform authorization (the owner handle is
//! rejected with `TPM_RC_VALUE`). Clearing re-seeds every hierarchy with an
//! empty authValue, so it is safe to run against a shared swtpm as long as
//! siblings use empty hierarchy auth too.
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
//! cargo run --example clear
//! ```

include!("support/connect.rs");

use rust_tpm::{
    AuthHandle, Data, EccCurve, Hierarchy, PcrSelectionList, PublicBuilder, SensitiveCreate,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    // Owner is not a valid Clear authorization; lockout and platform are.
    ctx.clear(AuthHandle::Lockout)?;

    // The TPM stays fully usable: hierarchies are re-seeded, not disabled.
    assert_eq!(ctx.get_random(8)?.as_bytes().len(), 8);
    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    ctx.flush_context(primary.object_handle)?;

    println!("clear: lockout clear ok, TPM usable afterwards");
    Ok(())
}
