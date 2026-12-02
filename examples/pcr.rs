//! PCR_Read / Extend / Event / Reset against a live swtpm.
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
//! cargo run --example pcr
//! ```

use rust_tpm::types::Event;
use rust_tpm::{Digest, DigestValues, HashingAlgorithm, PcrHandle, PcrSelectionList};
use sha2::{Digest as Sha2Digest, Sha256};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let pcr_sel = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 1])?;
    let pcrs = ctx.pcr_read(pcr_sel)?;
    assert_eq!(pcrs.pcr_values.digests().len(), 2);
    let before = pcrs.pcr_values.digests()[0].clone();

    let fixed = Digest::try_from([0x5au8; 32].to_vec())?;
    let digests = DigestValues::new([(HashingAlgorithm::Sha256, fixed.clone())])?;
    ctx.pcr_extend(PcrHandle::new(0)?, digests)?;
    let after = ctx.pcr_read(PcrSelectionList::from_indices(
        HashingAlgorithm::Sha256,
        &[0],
    )?)?;
    let mut expected_in = Vec::with_capacity(64);
    expected_in.extend_from_slice(before.as_bytes());
    expected_in.extend_from_slice(fixed.as_bytes());
    let expected = Sha256::digest(&expected_in);
    assert_eq!(
        after.pcr_values.digests()[0].as_bytes(),
        expected.as_slice()
    );

    let resettable = PcrHandle::pcr(16)?;
    ctx.pcr_event(resettable, Event::try_from(&b"measurement"[..])?)?;
    ctx.pcr_reset(resettable)?;
    println!("pcr: read/extend/event/reset ok");
    Ok(())
}
