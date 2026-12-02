//! ReadClock / ClockRateAdjust / ClockSet against a live swtpm.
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
//! cargo run --example clock
//! ```
//!
//! `ClockRateAdjust` only accepts `rate_adjust` in `-3..=3` (TPM_RC_VALUE
//! otherwise). `ClockSet` requires owner authorization and a value strictly
//! ahead of the current clock; swtpm rejects going backwards or standing still
//! with `TPM_RC_VALUE`.

include!("support/connect.rs");

use rust_tpm::Provision;

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let before = ctx.read_clock()?;
    assert!(before.clock_info.clock > 0 || before.time > 0);

    // Valid range is -3..=3; anything else is rejected with TPM_RC_VALUE.
    ctx.clock_rate_adjust(Provision::Owner, 1)?;
    ctx.clock_rate_adjust(Provision::Owner, -1)?;

    // Jump a full second ahead: swtpm refuses equal or lower values.
    ctx.clock_set(Provision::Owner, before.clock_info.clock + 1_000_000)?;
    let after = ctx.read_clock()?;
    assert!(after.clock_info.clock > before.clock_info.clock);

    println!(
        "clock: read/adjust/set ok (clock={}, time={})",
        after.clock_info.clock, after.time
    );
    Ok(())
}
