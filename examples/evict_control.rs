//! EvictControl persist / evict against a live swtpm.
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
//! cargo run --example evict_control
//! ```

include!("support/connect.rs");

use rust_tpm::{
    Data, EccCurve, Hierarchy, PcrSelectionList, Persistent, Provision, PublicBuilder,
    SensitiveCreate,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let persistent = Persistent::new(0x8100_00E1)?;
    // Tolerate a leftover persistent object from an earlier run.
    let _ = ctx.evict_control(Provision::Owner, persistent, persistent);

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let transient = primary.object_handle;

    ctx.evict_control(Provision::Owner, transient, persistent)?;
    // Transient handle is still tracked until flushed; persistent copy remains.
    ctx.flush_context(transient)?;

    let name = ctx.tr_get_name(persistent)?;
    assert!(!name.as_bytes().is_empty());

    ctx.evict_control(Provision::Owner, persistent, persistent)?;
    println!("evict_control: persist then evict 0x810000E1 ok");
    Ok(())
}
