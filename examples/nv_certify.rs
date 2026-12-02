//! NV_Certify against a live swtpm.
//!
//! Certifies the content of an NV index with a signing key, joining the NV
//! family (`nv`) with attestation. The NV index is always undefined on exit.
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
//! cargo run --example nv_certify
//! ```

include!("support/connect.rs");

use rust_tpm::command::CreateOptions;
use rust_tpm::types::AttestInfo;
use rust_tpm::{
    Data, EccCurve, HashingAlgorithm, Hierarchy, Marshal, MaxNvBuffer, NvAuth, NvIndexAttributes,
    NvIndexHandle, NvPublicBuilder, Provision, PublicBuilder, SignatureScheme,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let (private, public, _) = ctx.create(
        primary.object_handle,
        PublicBuilder::ecc_signing(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let loaded = ctx.load(primary.object_handle, private, public)?;
    let signer = loaded;

    let index = NvIndexHandle::new(0x0100_00D2)?;
    let payload = b"nv-certify";
    let size = u16::try_from(payload.len()).expect("payload fits u16");
    let _ = ctx.nv_undefine_space(Provision::Owner, index);
    let public = NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(size)
        .build()?;
    ctx.nv_define_space(Provision::Owner, None, public)?;
    ctx.nv_write(
        NvAuth::Owner,
        index,
        MaxNvBuffer::try_from(payload.to_vec())?,
        0,
    )?;

    let (attestation, signature) = ctx.nv_certify(
        Some(signer),
        NvAuth::Owner,
        index,
        Data::try_from(b"qualifying".to_vec())?,
        SignatureScheme::Null,
        size,
        0,
    )?;
    assert!(matches!(attestation.attested(), AttestInfo::Nv { .. }));
    let signature_len = signature.to_tpm_bytes().len();
    assert!(signature_len > 0);

    ctx.nv_undefine_space(Provision::Owner, index)?;
    ctx.flush_context(signer)?;
    ctx.flush_context(primary.object_handle)?;
    println!("nv_certify: signature_bytes={signature_len}");
    Ok(())
}
