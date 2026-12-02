//! Seal / Unseal against a live swtpm.
//!
//! Stores `inSensitive.data` under a storage parent and reads it back with
//! `TPM2_Unseal`. The combined `pcr` / `seal_unseal` examples cover the same
//! commands; this one keeps the seal helper steps minimal and named.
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
//! cargo run --example seal_unseal
//! ```

include!("support/connect.rs");

use rust_tpm::command::CreateOptions;
use rust_tpm::{Digest, EccCurve, Hierarchy, PublicBuilder, SensitiveData};

/// Seal `secret` under `parent` and unseal it again.
fn seal_roundtrip(
    ctx: &mut rust_tpm::command::Context<Box<dyn rust_tpm::Tcti>>,
    parent: rust_tpm::KeyHandle,
    secret: &[u8],
) -> rust_tpm::Result<Vec<u8>> {
    let (private, public, _) = ctx.create(
        parent,
        PublicBuilder::sealed_data(Digest::default())?,
        CreateOptions {
            sensitive_data: SensitiveData::try_from(secret)?,
            ..CreateOptions::default()
        },
    )?;
    let loaded = ctx.load(parent, private, public)?;
    let plain = ctx.unseal(loaded)?;
    let out = plain.as_ref().to_vec();
    ctx.flush_context(loaded)?;
    Ok(out)
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;

    // The TPM rejects a sealed object with zero-length sensitive data
    // (TPM_RC_ATTRIBUTES), so both payloads carry content.
    for secret in [&b"secret-blob"[..], &b"second-secret"[..]] {
        let recovered = seal_roundtrip(&mut ctx, primary.object_handle, secret)?;
        assert_eq!(recovered, secret);
    }

    ctx.flush_context(primary.object_handle)?;
    println!("seal_unseal: sealed/unsealed 11- and 13-byte payloads");
    Ok(())
}
