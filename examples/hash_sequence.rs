//! Startup + HashSequenceStart/Update/Complete against a live swtpm.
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
//! cargo run --example hash_sequence
//! ```

use rust_tpm::{Auth, HashingAlgorithm, Hierarchy, MaxBuffer};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;
    let seq = ctx.hash_sequence_start(Auth::default(), HashingAlgorithm::Sha256)?;
    ctx.sequence_update(seq.sequence_handle, MaxBuffer::try_from(b"hi".to_vec())?)?;
    let digest =
        ctx.sequence_complete(seq.sequence_handle, MaxBuffer::default(), Hierarchy::Null)?;
    assert_eq!(digest.result.len(), 32);
    println!("hash_sequence: sha256_len={}", digest.result.len());
    Ok(())
}
