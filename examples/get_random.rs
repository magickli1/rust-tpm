//! Startup + GetRandom against a live swtpm.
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
//! cargo run --example get_random
//! ```

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;
    let digest = ctx.get_random(16)?;
    let bytes = digest.as_bytes();
    assert_eq!(
        bytes.len(),
        16,
        "GetRandom should return the requested length"
    );
    println!("get_random: {} bytes", bytes.len());
    Ok(())
}
