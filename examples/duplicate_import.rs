//! Duplicate + Import against a live swtpm.
//!
//! Creates a non-fixed child authorized by `PolicyCommandCode(Duplicate)`,
//! duplicates it to a second primary, imports, and loads the result.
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
//! cargo run --example duplicate_import
//! ```

include!("support/connect.rs");

use rust_tpm::command::sessions::SessionAttributes;
use rust_tpm::types::constants::{CommandCode, TPM_CC_DUPLICATE};
use rust_tpm::types::{AsymmetricScheme, KdfScheme, PublicParameters};
use rust_tpm::{
    Data, EccCurve, HashingAlgorithm, Hierarchy, ObjectAttributes, PcrSelectionList, PublicBuilder,
    SensitiveCreate, SessionType, SymmetricDefinition,
};

fn duplicable_ecc(policy: rust_tpm::Digest) -> rust_tpm::Result<rust_tpm::Public> {
    // Clear fixedTPM/fixedParent/userWithAuth so USER auth is the Duplicate policy.
    let attrs = ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::DECRYPT
        | ObjectAttributes::SIGN_ENCRYPT;
    Ok(PublicBuilder::new(PublicParameters::Ecc {
        symmetric: SymmetricDefinition::Null,
        scheme: AsymmetricScheme::Null,
        curve: EccCurve::NistP256,
        kdf: KdfScheme::Null,
    })
    .with_object_attributes(attrs)
    .with_auth_policy(policy)
    .build()?)
}

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let trial = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Trial,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    let trial_policy = trial.policy().expect("trial policy");
    ctx.policy_command_code(trial_policy, CommandCode::from(TPM_CC_DUPLICATE))?;
    let auth_policy = ctx.policy_get_digest(trial_policy)?;
    ctx.flush_context(trial.handle().expect("trial handle"))?;

    // Keep at most two loaded objects until after Duplicate (small swtpm slot limit).
    let src_primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;

    let created = ctx.create(
        src_primary.object_handle,
        SensitiveCreate::default(),
        duplicable_ecc(auth_policy)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let public = created.out_public.clone();
    let loaded = ctx.load(
        src_primary.object_handle,
        created.out_private,
        created.out_public,
    )?;

    let dst_primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;

    let mut session = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    session.set_attributes(SessionAttributes::CONTINUE_SESSION);
    let policy = session.policy().expect("policy session");
    ctx.policy_command_code(policy, CommandCode::from(TPM_CC_DUPLICATE))?;

    let dup = ctx.execute_with_session(Some(&mut session), |c| {
        c.duplicate(
            loaded.object_handle,
            Some(dst_primary.object_handle),
            Data::default(),
            SymmetricDefinition::Null,
        )
    })?;
    ctx.flush_context(session.handle().expect("policy handle"))?;
    ctx.flush_context(loaded.object_handle)?;
    ctx.flush_context(src_primary.object_handle)?;

    let imported = ctx.import(
        dst_primary.object_handle,
        dup.encryption_key_out,
        public.clone(),
        dup.duplicate,
        dup.out_sym_seed,
        SymmetricDefinition::Null,
    )?;
    let under_dst = ctx.load(dst_primary.object_handle, imported, public)?;
    let _ = ctx.read_public(under_dst.object_handle)?;

    ctx.flush_context(under_dst.object_handle)?;
    ctx.flush_context(dst_primary.object_handle)?;
    println!("duplicate_import: policy Duplicate + import/load ok");
    Ok(())
}
