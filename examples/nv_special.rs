//! NV counter / bits / extend indexes against a live swtpm.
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
//! cargo run --example nv_special
//! ```

include!("support/connect.rs");

use rust_tpm::{
    HashingAlgorithm, MaxNvBuffer, NvAuth, NvIndexAttributes, NvIndexHandle, NvPublicBuilder,
    Provision,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let counter = NvIndexHandle::new(0x0100_00D2)?;
    let bits = NvIndexHandle::new(0x0100_00D3)?;
    let extend = NvIndexHandle::new(0x0100_00D4)?;
    for index in [counter, bits, extend] {
        let _ = ctx.nv_undefine_space(Provision::Owner, index);
    }

    ctx.nv_define_space(
        Provision::Owner,
        None,
        NvPublicBuilder::default()
            .with_nv_index(counter)
            .with_name_alg(HashingAlgorithm::Sha256)
            .with_attributes(NvIndexAttributes::owner_read_write() | NvIndexAttributes::NT_COUNTER)
            .with_data_size(8)
            .build()?,
    )?;
    ctx.nv_increment(NvAuth::Owner, counter)?;
    let after_first = u64::from_be_bytes(
        ctx.nv_read(NvAuth::Owner, counter, 8, 0)?
            .as_bytes()
            .try_into()
            .expect("counter is 8 bytes"),
    );
    ctx.nv_increment(NvAuth::Owner, counter)?;
    let after_second = u64::from_be_bytes(
        ctx.nv_read(NvAuth::Owner, counter, 8, 0)?
            .as_bytes()
            .try_into()
            .expect("counter is 8 bytes"),
    );
    assert_eq!(after_second, after_first + 1);
    assert!(after_first >= 1);

    ctx.nv_define_space(
        Provision::Owner,
        None,
        NvPublicBuilder::default()
            .with_nv_index(bits)
            .with_name_alg(HashingAlgorithm::Sha256)
            .with_attributes(NvIndexAttributes::owner_read_write() | NvIndexAttributes::NT_BITS)
            .with_data_size(8)
            .build()?,
    )?;
    ctx.nv_set_bits(NvAuth::Owner, bits, 0x8000_0000_0000_0001)?;
    let bits_bytes = ctx.nv_read(NvAuth::Owner, bits, 8, 0)?;
    assert_eq!(
        bits_bytes.as_bytes(),
        &0x8000_0000_0000_0001u64.to_be_bytes()
    );

    ctx.nv_define_space(
        Provision::Owner,
        None,
        NvPublicBuilder::default()
            .with_nv_index(extend)
            .with_name_alg(HashingAlgorithm::Sha256)
            .with_attributes(NvIndexAttributes::owner_read_write() | NvIndexAttributes::NT_EXTEND)
            .with_data_size(32)
            .build()?,
    )?;
    ctx.nv_extend(
        NvAuth::Owner,
        extend,
        MaxNvBuffer::try_from(b"rust-tpm-extend".to_vec())?,
    )?;
    let digest = ctx.nv_read(NvAuth::Owner, extend, 32, 0)?;
    assert_eq!(digest.as_bytes().len(), 32);
    assert_ne!(digest.as_bytes(), &[0u8; 32]);

    for index in [counter, bits, extend] {
        ctx.nv_undefine_space(Provision::Owner, index)?;
    }
    println!("nv_special: counter/bits/extend ok");
    Ok(())
}
