//! Startup against a live swtpm.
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
//! cargo run --example startup
//! ```
//!
//! `TPM2_Startup` is legal once per power cycle; the shared bootstrap tolerates
//! the `TPM_RC_INITIALIZE` a second caller receives. This example makes that
//! rule explicit by issuing Startup again on an already-started TPM.
//!
//! Shutdown lives in `self_test`, which runs last in the e2e loop.

include!("support/connect.rs");

use rust_tpm::{ResponseCode, StartupType};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;
    assert_eq!(ctx.get_random(8)?.as_bytes().len(), 8);

    let rc = ctx
        .startup(StartupType::Clear)
        .expect_err("a started TPM must reject a second Startup");
    let code = rc
        .response_code()
        .expect("Startup failure carries a TPM RC");
    assert_eq!(code.base(), ResponseCode::INITIALIZE);

    println!("startup: second Startup rejected with {code}");
    Ok(())
}
