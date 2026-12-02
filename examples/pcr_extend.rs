//! PCR_Read / PCR_Extend split out from the combined `pcr` example.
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
//! cargo run --example pcr_extend
//! ```

include!("support/connect.rs");

use rust_tpm::{Digest, DigestValues, HashingAlgorithm, PcrHandle, PcrSelectionList};
use sha2::{Digest as Sha2Digest, Sha256};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let before = ctx.pcr_read(PcrSelectionList::from_indices(
        HashingAlgorithm::Sha256,
        &[0],
    )?)?;
    let prior = before.pcr_values.digests()[0].clone();

    let update = Digest::try_from([0xa5u8; 32].to_vec())?;
    let digests = DigestValues::new([(HashingAlgorithm::Sha256, update.clone())])?;
    ctx.pcr_extend(PcrHandle::new(0)?, digests)?;

    let after = ctx.pcr_read(PcrSelectionList::from_indices(
        HashingAlgorithm::Sha256,
        &[0],
    )?)?;
    // Extend is SHA-256(prior || update), never a plain overwrite.
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(prior.as_bytes());
    input.extend_from_slice(update.as_bytes());
    let expected = Sha256::digest(&input);
    assert_eq!(
        after.pcr_values.digests()[0].as_bytes(),
        expected.as_slice()
    );

    println!("pcr_extend: pcr0 extended with new=sha256(old||update)");
    Ok(())
}
