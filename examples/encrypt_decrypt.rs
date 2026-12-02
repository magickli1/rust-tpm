//! EncryptDecrypt + EncryptDecrypt2 against a live swtpm.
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
//! cargo run --example encrypt_decrypt
//! ```

include!("support/connect.rs");

use rust_tpm::types::{Iv, PublicParameters, SymmetricMode};
use rust_tpm::{
    Data, EccCurve, Hierarchy, MaxBuffer, ObjectAttributes, PcrSelectionList, PublicBuilder,
    SensitiveCreate, SymmetricDefinition,
};

fn sym_key_template() -> rust_tpm::Result<rust_tpm::Public> {
    let attrs = ObjectAttributes::FIXED_TPM
        | ObjectAttributes::FIXED_PARENT
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::USER_WITH_AUTH
        | ObjectAttributes::DECRYPT
        | ObjectAttributes::SIGN_ENCRYPT;
    Ok(PublicBuilder::new(PublicParameters::SymCipher(
        SymmetricDefinition::AES_128_CFB,
    ))
    .with_object_attributes(attrs)
    .build()?)
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let parent = primary.object_handle;

    let created = ctx.create(
        parent,
        SensitiveCreate::default(),
        sym_key_template()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let loaded = ctx.load(parent, created.out_private, created.out_public)?;
    let key = loaded.object_handle;

    let plain = MaxBuffer::try_from(b"ping-pong-aes!".to_vec())?;
    let iv = Iv::try_from(vec![0u8; 16])?;

    let enc = ctx.encrypt_decrypt(key, false, SymmetricMode::Cfb, iv.clone(), plain.clone())?;
    let dec = ctx.encrypt_decrypt(key, true, SymmetricMode::Cfb, iv.clone(), enc.out_data)?;
    assert_eq!(dec.out_data.as_bytes(), plain.as_bytes());

    let enc2 = ctx.encrypt_decrypt_2(key, plain.clone(), false, SymmetricMode::Cfb, iv.clone())?;
    let dec2 = ctx.encrypt_decrypt_2(key, enc2.out_data, true, SymmetricMode::Cfb, iv)?;
    assert_eq!(dec2.out_data.as_bytes(), plain.as_bytes());

    ctx.flush_context(key)?;
    ctx.flush_context(parent)?;
    println!("encrypt_decrypt: AES-128-CFB encrypt/decrypt + EncryptDecrypt2 ok");
    Ok(())
}
