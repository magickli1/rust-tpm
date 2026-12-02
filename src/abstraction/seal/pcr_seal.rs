//! PCR-bound seal → durable product → policy unseal.

use crate::command::context::Context;
use crate::command::error::Result;
use crate::command::sessions::with_pcr_policy_session;
use crate::command::CreateOptions;
use crate::tcti::Tcti;
use crate::types::handles::KeyHandle;
use crate::types::interface_types::{EccCurve, HashingAlgorithm, Hierarchy};
use crate::types::{PcrSelectionList, PublicBuilder, SensitiveData};

use super::durable::SealProduct;

/// Seal with PolicyPCR over indices in the SHA-256 bank.
///
/// Use [`seal_pcr_bound_product_with_selection`] for other banks.
///
/// # Errors
/// Returns an error for invalid or unallocated PCRs, invalid plaintext length, or a TPM or
/// transport failure.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM whose PCR 0 bank can satisfy PolicyPCR.
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::abstraction::seal::{recover_pcr_bound_plaintext, seal_pcr_bound_product};
/// use rust_tpm::StartupType;
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let product = seal_pcr_bound_product(&mut ctx, b"secret", &[0])?;
/// let plain = recover_pcr_bound_plaintext(&mut ctx, &product, &[0])?;
/// assert_eq!(plain.as_bytes(), b"secret");
/// # Ok(())
/// # }
/// ```
pub fn seal_pcr_bound_product<T: Tcti>(
    ctx: &mut Context<T>,
    plaintext: &[u8],
    pcrs: &[u8],
) -> Result<SealProduct> {
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, pcrs)?;
    seal_pcr_bound_product_with_selection(ctx, plaintext, &selection)
}

/// Seal with PolicyPCR over the given PCR banks in selection order.
///
/// # Errors
/// Returns an error for an empty or unallocated PCR selection, invalid plaintext length,
/// or a TPM or transport failure.
pub fn seal_pcr_bound_product_with_selection<T: Tcti>(
    ctx: &mut Context<T>,
    plaintext: &[u8],
    pcrs: &PcrSelectionList,
) -> Result<SealProduct> {
    let sensitive = SensitiveData::try_from(plaintext)?;
    let auth_policy =
        with_pcr_policy_session(ctx, pcrs, |ctx| ctx.policy_digest_for_loaded_session(0))?;
    let public = PublicBuilder::sealed_data(auth_policy)?;

    let primary = ctx.create_primary(
        Hierarchy::Owner,
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        CreateOptions::default(),
    )?;
    let parent = primary.object_handle;
    let result = (|| {
        let (sealed_private, sealed_public, _) = ctx.create(
            parent,
            public,
            CreateOptions {
                sensitive_data: sensitive,
                ..CreateOptions::default()
            },
        )?;
        Ok(SealProduct {
            parent_context: ctx.context_save(parent)?,
            sealed_private,
            sealed_public,
        })
    })();
    let flushed = ctx.flush_context(parent);
    result.and_then(|product| flushed.map(|()| product))
}

/// Recover plaintext sealed to indices in the SHA-256 bank.
///
/// Use [`recover_pcr_bound_plaintext_with_selection`] for other banks.
///
/// # Errors
/// Returns an error if the PCR selection is invalid or the policy cannot be satisfied,
/// or if a TPM command or the transport fails.
pub fn recover_pcr_bound_plaintext<T: Tcti>(
    ctx: &mut Context<T>,
    product: &SealProduct,
    pcrs: &[u8],
) -> Result<SensitiveData> {
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, pcrs)?;
    recover_pcr_bound_plaintext_with_selection(ctx, product, &selection)
}

/// Recover plaintext sealed to the given PCR banks. Reuse the seal-time bank order.
///
/// # Errors
/// Returns an error if the PCR selection is invalid or the policy cannot be satisfied,
/// or if a TPM command or the transport fails.
pub fn recover_pcr_bound_plaintext_with_selection<T: Tcti>(
    ctx: &mut Context<T>,
    product: &SealProduct,
    pcrs: &PcrSelectionList,
) -> Result<SensitiveData> {
    let loaded_parent = ctx.context_load(product.parent_context.clone())?;
    let result = (|| {
        let loaded = ctx.load(
            KeyHandle::try_from(loaded_parent)?,
            product.sealed_private.clone(),
            product.sealed_public.clone(),
        )?;
        let result = with_pcr_policy_session(ctx, pcrs, |ctx| ctx.unseal(loaded));
        let flushed = ctx.flush_context(loaded);
        result.and_then(|plaintext| flushed.map(|()| plaintext))
    })();
    let flushed = ctx.flush_context(loaded_parent);
    result.and_then(|plaintext| flushed.map(|()| plaintext))
}
