//! ClearControl against a live swtpm.
//!
//! Disabling `TPM2_Clear` through clearControl is idempotent on swtpm and does
//! not disturb later traffic, so the example always restores the enabled state
//! before exiting. `TPM2_Clear` itself is covered by the `clear` example.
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
//! cargo run --example clear_control
//! ```

include!("support/connect.rs");

use rust_tpm::AuthHandle;

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    ctx.clear_control(AuthHandle::Platform, true)?;
    ctx.clear_control(AuthHandle::Platform, false)?;

    // The TPM stays usable after toggling the clear disable flag.
    assert_eq!(ctx.get_random(8)?.as_bytes().len(), 8);
    println!("clear_control: disable/enable ok");
    Ok(())
}
