//! RSA_Encrypt / RSA_Decrypt against a live swtpm.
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
//! cargo run --example rsa_encrypt
//! ```

include!("support/connect.rs");

use rust_tpm::types::{AsymmetricScheme, PublicKeyRsa, PublicParameters, RsaDecryptScheme};
use rust_tpm::{
    Data, EccCurve, HashingAlgorithm, Hierarchy, ObjectAttributes, PcrSelectionList, PublicBuilder,
    SensitiveCreate, SymmetricDefinition,
};

fn rsa_decrypt_template() -> rust_tpm::Result<rust_tpm::Public> {
    let attrs = ObjectAttributes::FIXED_TPM
        | ObjectAttributes::FIXED_PARENT
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::USER_WITH_AUTH
        | ObjectAttributes::DECRYPT;
    Ok(PublicBuilder::new(PublicParameters::Rsa {
        symmetric: SymmetricDefinition::Null,
        scheme: AsymmetricScheme::Null,
        key_bits: 2048,
        exponent: 0,
    })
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
        rsa_decrypt_template()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let loaded = ctx.load(parent, created.out_private, created.out_public)?;
    let key = loaded.object_handle;

    let scheme: RsaDecryptScheme = AsymmetricScheme::Oaep(HashingAlgorithm::Sha256);
    let message = PublicKeyRsa::try_from(b"rust-tpm".to_vec())?;
    let cipher = ctx.rsa_encrypt(key, message.clone(), scheme, Data::default())?;
    let plain = ctx.rsa_decrypt(key, cipher, scheme, Data::default())?;
    assert_eq!(plain.as_ref(), message.as_ref());

    ctx.flush_context(key)?;
    ctx.flush_context(parent)?;
    println!("rsa_encrypt: OAEP-SHA256 encrypt/decrypt ok");
    Ok(())
}
