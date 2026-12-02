//! Startup + GetCapability against a live swtpm.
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
//! cargo run --example get_capability
//! ```

use rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR_VALUE;

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;
    let value = rust_tpm::abstraction::capability::get_family_indicator(&mut ctx)?;
    assert_eq!(
        value, TPM_PT_FAMILY_INDICATOR_VALUE,
        "family indicator should match TPM 2.0"
    );
    let max = rust_tpm::abstraction::capability::max_get_random_bytes(&mut ctx)?;
    println!("get_capability: family={value:#x} max_random={max}");
    Ok(())
}
