//! CreatePrimary + signing key + Quote against a live swtpm.
//!
//! Uses the TCG IAK default template (`restricted | sign`, ECDSA/SHA-256 on
//! NIST P-256) because `TPM2_Quote` only accepts a restricted signing key.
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
//! cargo run --example quote
//! ```

include!("support/connect.rs");

use rust_tpm::types::AttestInfo;
use rust_tpm::{
    Data, HashingAlgorithm, Hierarchy, Marshal, PcrSelectionList, PrimaryTemplate, SensitiveCreate,
    SignatureScheme,
};

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    // Restricted signing primary: the only key class TPM2_Quote will sign with.
    let iak = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PrimaryTemplate::IakEccNistP256.to_public()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;

    let quote = ctx.quote(
        iak.object_handle,
        Data::try_from(b"nonce".to_vec())?,
        SignatureScheme::Null,
        PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0])?,
    )?;
    assert!(matches!(quote.quoted.attested(), AttestInfo::Quote { .. }));
    let signature_len = quote.signature.to_tpm_bytes().len();
    assert!(signature_len > 0);

    ctx.flush_context(iak.object_handle)?;
    println!("quote: signature_bytes={signature_len}");
    Ok(())
}
