//! Startup + CreatePrimary + FlushContext against a live swtpm.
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
//! cargo run --example create_primary
//! ```

use rust_tpm::{Data, EccCurve, Hierarchy, PcrSelectionList, PublicBuilder, SensitiveCreate};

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
    assert_ne!(primary.object_handle.value(), 0);
    let public = ctx.read_public(primary.object_handle)?;
    assert!(!public.name.is_empty());
    ctx.flush_context(primary.object_handle)?;
    println!(
        "create_primary: handle={:?} name_len={}",
        primary.object_handle,
        public.name.len()
    );
    Ok(())
}
