//! HMAC + HMAC sequence against a live swtpm.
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
//! cargo run --example hmac
//! ```

include!("support/connect.rs");

use rust_tpm::command::CreateOptions;
use rust_tpm::types::{KeyedHashScheme, PublicParameters};
use rust_tpm::{
    Auth, EccCurve, HashingAlgorithm, Hierarchy, MaxBuffer, ObjectAttributes, PublicBuilder,
};

fn hmac_key_template() -> rust_tpm::Result<rust_tpm::Public> {
    let attrs = ObjectAttributes::FIXED_TPM
        | ObjectAttributes::FIXED_PARENT
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::USER_WITH_AUTH
        | ObjectAttributes::SIGN_ENCRYPT;
    Ok(
        PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Hmac(
            HashingAlgorithm::Sha256,
        )))
        .with_object_attributes(attrs)
        .build()?,
    )
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let parent = primary.object_handle;

    let (private, public, _) =
        ctx.create(parent, hmac_key_template()?, CreateOptions::default())?;
    let loaded = ctx.load(parent, private, public)?;
    let key = loaded;

    let msg = MaxBuffer::try_from(b"rust-tpm".to_vec())?;
    let one_shot = ctx.hmac(key, msg.clone(), HashingAlgorithm::Sha256)?;
    assert_eq!(one_shot.len(), 32);

    let seq = ctx.hmac_start(key, Auth::default(), HashingAlgorithm::Sha256)?;
    ctx.sequence_update(seq, MaxBuffer::try_from(b"rust".to_vec())?)?;
    let sequenced =
        ctx.sequence_complete(seq, MaxBuffer::try_from(b"-tpm".to_vec())?, Hierarchy::Null)?;
    assert_eq!(sequenced.result.as_bytes(), one_shot.as_bytes());

    ctx.flush_context(key)?;
    ctx.flush_context(parent)?;
    println!("hmac: one-shot and sequence match (32-byte sha256)");
    Ok(())
}
