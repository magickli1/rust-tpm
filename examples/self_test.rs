//! SelfTest / GetTestResult / IncrementalSelfTest / StirRandom / Shutdown
//! against a live swtpm.
//!
//! Runs last in the e2e examples loop: Shutdown resets PCR and session state,
//! so every sibling runs against the same unshutdown TPM image first.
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
//! cargo run --example self_test
//! ```

use rust_tpm::{SensitiveData, StartupType};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let clock = ctx.read_clock()?;
    assert!(clock.clock_info.clock > 0 || clock.time > 0);
    ctx.self_test(false)?;
    let test = ctx.get_test_result()?;
    assert_eq!(u32::from(test.test_result), 0);
    ctx.stir_random(SensitiveData::try_from(&b"simulator entropy"[..])?)?;
    // Empty TPM2B list = "test every algorithm this TPM implements".
    ctx.incremental_self_test(&[])?;
    let after = ctx.get_test_result()?;
    assert_eq!(u32::from(after.test_result), 0);
    ctx.shutdown(StartupType::Clear)?;
    println!(
        "self_test: clock={} test_result=0 incremental_self_test+shutdown ok",
        clock.clock_info.clock
    );
    Ok(())
}
