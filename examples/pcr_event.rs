//! PCR_Event against a live swtpm (no auth, resettable PCR required).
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
//! cargo run --example pcr_event
//! ```

include!("support/connect.rs");

use rust_tpm::types::Event;
use rust_tpm::{HashingAlgorithm, PcrHandle, PcrSelectionList};
use sha2::{Digest as Sha2Digest, Sha256};

const PCR: u8 = 16;

fn read_pcr(
    ctx: &mut rust_tpm::command::Context<Box<dyn rust_tpm::Tcti>>,
) -> rust_tpm::Result<Vec<u8>> {
    let read = ctx.pcr_read(PcrSelectionList::from_indices(
        HashingAlgorithm::Sha256,
        &[PCR],
    )?)?;
    Ok(read.pcr_values.digests()[0].as_bytes().to_vec())
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    // PCR 16 is resettable in the PC Client profile that swtpm implements.
    let pcr = PcrHandle::pcr(PCR)?;
    ctx.pcr_reset(pcr)?;
    let prior = read_pcr(&mut ctx)?;

    let event = Event::try_from(&b"measurement"[..])?;
    ctx.pcr_event(pcr, event)?;

    // PCR_Event hashes the event data itself, then extends with that digest.
    let hashed_event = Sha256::digest(b"measurement");
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(&prior);
    input.extend_from_slice(&hashed_event);
    let expected = Sha256::digest(&input);
    assert_eq!(read_pcr(&mut ctx)?, expected.as_slice());

    ctx.pcr_reset(pcr)?;
    println!("pcr_event: pcr{PCR} extended with sha256(event), then reset");
    Ok(())
}
