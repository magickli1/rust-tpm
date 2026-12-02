//! Salted HMAC session with response encryption against a live swtpm.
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
//! cargo run --example salted_session
//! ```

use rust_tpm::command::sessions::SessionAttributes;
use rust_tpm::types::SymmetricMode;
use rust_tpm::{
    Data, EccCurve, HashingAlgorithm, Hierarchy, PcrSelectionList, PublicBuilder, SensitiveCreate,
    SessionType, SymmetricDefinition,
};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let mut session = ctx
        .start_auth_session(
            Some(primary.object_handle),
            None,
            SessionType::Hmac,
            SymmetricDefinition::Aes {
                key_bits: 128,
                mode: SymmetricMode::Cfb,
            },
            HashingAlgorithm::Sha256,
        )?
        .session;
    session.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::ENCRYPT);
    let random = ctx.execute_with_session(Some(&mut session), |c| c.get_random(16))?;
    assert_eq!(random.len(), 16);

    ctx.flush_context(session.handle().expect("session handle"))?;
    ctx.flush_context(primary.object_handle)?;
    println!(
        "salted_session: encrypted get_random {} bytes",
        random.len()
    );
    Ok(())
}
