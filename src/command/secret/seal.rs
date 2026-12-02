//! Seal plaintext under a fresh storage primary and produce a durable product.

use crate::command::context::Context;
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{
    Auth, Data, Digest, PcrSelectionList, Private, Public, PublicBuilder, SavedContext,
    SensitiveCreate, SensitiveData,
};
use crate::command::tpmi::{EccCurve, Hierarchy};
use crate::tcti::Tcti;

/// Durable seal product: parent context + sealed private/public blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealProduct {
    /// `ContextSave` blob for the storage primary.
    pub parent_context: SavedContext,
    /// `TPM2B_PRIVATE`.
    pub sealed_private: Private,
    /// `TPM2B_PUBLIC`.
    pub sealed_public: Public,
}

/// Create primary → seal → save parent context (transient parent is flushed).
///
/// Commands: `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_ContextSave`, `TPM2_FlushContext`.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{recover_sealed_plaintext, seal_to_durable_product, StartupType};
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let product = seal_to_durable_product(&mut ctx, b"secret")?;
/// let plain = recover_sealed_plaintext(&mut ctx, &product)?;
/// assert_eq!(plain.as_bytes(), b"secret");
/// # Ok(())
/// # }
/// ```
pub fn seal_to_durable_product<T: Tcti>(
    ctx: &mut Context<T>,
    plaintext: &[u8],
) -> Result<SealProduct> {
    let sensitive = SensitiveCreate::new(Auth::default(), SensitiveData::try_from(plaintext)?);
    let sealed_public = PublicBuilder::sealed_data(Digest::default())?;
    let primary = ctx.create_primary(
        Hierarchy::Owner,
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    ctx.execute_with_temporary_object(primary.object_handle, |ctx, parent| {
        let created = ctx.create(
            KeyHandle::from(parent),
            sensitive,
            sealed_public,
            Data::default(),
            PcrSelectionList::default(),
        )?;
        Ok(SealProduct {
            parent_context: ctx.context_save(parent)?,
            sealed_private: created.out_private,
            sealed_public: created.out_public,
        })
    })
}

/// Reload parent context → Load → Unseal (password auth).
///
/// Commands: `TPM2_ContextLoad`, `TPM2_Load`, `TPM2_Unseal`. Returns the sealed
/// [`SensitiveData`].
///
/// [`seal_to_durable_product`] flushes the transient parent, so a product sealed by
/// one call is still recoverable later in the same `Context`. Keep the [`SealProduct`]
/// if the plaintext is needed after the current scope: its three fields marshal via
/// [`to_tpm_bytes`](crate::to_tpm_bytes) / [`from_tpm_bytes`](crate::from_tpm_bytes).
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{recover_sealed_plaintext, seal_to_durable_product, StartupType};
///
/// // Seal and unseal in separate steps: the parent is already flushed by the
/// // time `product` is returned, so no transient parent handle is left behind.
/// fn seal_then_unseal(ctx: &mut Context<Box<dyn rust_tpm::Tcti>>) -> rust_tpm::Result<()> {
///     let product = seal_to_durable_product(ctx, b"hunter2")?;
///     let plaintext = recover_sealed_plaintext(ctx, &product)?;
///     assert_eq!(plaintext.as_bytes(), b"hunter2");
///     Ok(())
/// }
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
/// seal_then_unseal(&mut ctx)
/// # }
/// ```
pub fn recover_sealed_plaintext<T: Tcti>(
    ctx: &mut Context<T>,
    product: &SealProduct,
) -> Result<SensitiveData> {
    let loaded_parent = ctx
        .context_load(product.parent_context.clone())?
        .loaded_handle;
    ctx.execute_with_temporary_object(loaded_parent, |ctx, parent| {
        let loaded = ctx.load(
            KeyHandle::from(parent),
            product.sealed_private.clone(),
            product.sealed_public.clone(),
        )?;
        ctx.execute_with_temporary_object(loaded.object_handle, |ctx, child| ctx.unseal(child))
    })
}
