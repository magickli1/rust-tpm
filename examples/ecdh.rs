//! ECDH_KeyGen / ECDH_ZGen against a live swtpm.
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
//! cargo run --example ecdh
//! ```

include!("support/connect.rs");

use rust_tpm::command::CreateOptions;
use rust_tpm::types::{AsymmetricScheme, EccPoint, KdfScheme, PublicParameters, PublicUnique};
use rust_tpm::{EccCurve, Hierarchy, ObjectAttributes, PublicBuilder, SymmetricDefinition};

fn ecc_decrypt_template() -> rust_tpm::Result<rust_tpm::Public> {
    let attrs = ObjectAttributes::FIXED_TPM
        | ObjectAttributes::FIXED_PARENT
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::USER_WITH_AUTH
        | ObjectAttributes::DECRYPT;
    Ok(PublicBuilder::new(PublicParameters::Ecc {
        symmetric: SymmetricDefinition::Null,
        scheme: AsymmetricScheme::Null,
        curve: EccCurve::NistP256,
        kdf: KdfScheme::Null,
    })
    .with_object_attributes(attrs)
    .build()?)
}

fn ecc_point(public: &rust_tpm::Public) -> rust_tpm::Result<EccPoint> {
    match public.unique() {
        PublicUnique::Ecc(point) => Ok(point.clone()),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "expected ECC unique",
        }),
    }
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let parent = primary.object_handle;

    let (a_private, a_public, _) =
        ctx.create(parent, ecc_decrypt_template()?, CreateOptions::default())?;
    let a_loaded = ctx.load(parent, a_private, a_public.clone())?;
    let (b_private, b_public, _) =
        ctx.create(parent, ecc_decrypt_template()?, CreateOptions::default())?;
    let b_loaded = ctx.load(parent, b_private, b_public.clone())?;

    let keygen = ctx.ecdh_key_gen(a_loaded)?;
    assert!(!keygen.z_point.x.as_bytes().is_empty());
    assert!(!keygen.pub_point.x.as_bytes().is_empty());

    let z_ab = ctx.ecdh_z_gen(a_loaded, ecc_point(&b_public)?)?;
    let z_ba = ctx.ecdh_z_gen(b_loaded, ecc_point(&a_public)?)?;
    assert_eq!(z_ab, z_ba);

    ctx.flush_context(a_loaded)?;
    ctx.flush_context(b_loaded)?;
    ctx.flush_context(parent)?;
    println!("ecdh: KeyGen + matching ZGen secrets ok");
    Ok(())
}
