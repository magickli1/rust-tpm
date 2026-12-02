//! Startup + StartAuthSession + FlushContext against a live swtpm.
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
//! cargo run --example start_auth_session
//! ```

use rust_tpm::{HashingAlgorithm, SessionType, SymmetricDefinition};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;
    let session = ctx.start_auth_session(
        None,
        None,
        SessionType::Hmac,
        SymmetricDefinition::Null,
        HashingAlgorithm::Sha256,
    )?;
    let handle = session.session.handle().expect("session handle");
    ctx.flush_context(handle)?;
    println!("start_auth_session: flushed HMAC session {handle:?}");
    Ok(())
}
