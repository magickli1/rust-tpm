//! NV define / write / read / undefine against a live swtpm.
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
//! cargo run --example nv
//! ```

include!("support/connect.rs");

use rust_tpm::{
    HashingAlgorithm, MaxNvBuffer, NvAuth, NvIndexAttributes, NvIndexHandle, NvPublicBuilder,
    Provision,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    // Owner-range index with an ordinary read/write policy.
    let index = NvIndexHandle::new(0x0100_00D1)?;
    let payload = b"rust-tpm-nv";
    let size = u16::try_from(payload.len()).expect("payload fits u16");

    // Tolerate a leftover index from an earlier run against the same swtpm.
    let _ = ctx.nv_undefine_space(Provision::Owner, index);

    let public = NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(size)
        .build()?;
    ctx.nv_define_space(Provision::Owner, None, public)?;

    let defined = ctx.nv_read_public(index)?;
    assert_eq!(defined.nv_public.data_size(), size);

    ctx.nv_write(
        NvAuth::Owner,
        index,
        MaxNvBuffer::try_from(payload.to_vec())?,
        0,
    )?;
    let readback = ctx.nv_read(NvAuth::Owner, index, size, 0)?;
    assert_eq!(readback.as_bytes(), payload);

    // Partial read from a non-zero offset must slice the same payload.
    let tail = ctx.nv_read(NvAuth::Owner, index, 4, size - 4)?;
    assert_eq!(tail.as_bytes(), &payload[payload.len() - 4..]);

    ctx.nv_undefine_space(Provision::Owner, index)?;
    println!("nv: define/write/read/undefine ok ({size} bytes)");
    Ok(())
}
