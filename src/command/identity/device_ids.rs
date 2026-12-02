//! IAK / IDevID primary helpers (§2.6 — distinct TCG templates).

use crate::command::context::Context;
use crate::command::error::Result;
use crate::command::handles::{ObjectHandle, Persistent};
use crate::command::identity::nv_indexes::{HANDLE_IAK_PERSISTENT, HANDLE_IDEVID_PERSISTENT};
use crate::command::structures::{Data, PcrSelectionList, PrimaryTemplate, SensitiveCreate};
use crate::command::tpmi::{Hierarchy, Provision};
use crate::tcti::Tcti;

/// Create an IAK ECC primary under endorsement.
///
/// `TPM2_CreatePrimary` uses the endorsement hierarchy. When `persist_to` is
/// set, `TPM2_EvictControl` stores the object there. Returns `(handle, persisted)`.
///
/// Pair with [`crate::identity::IdentityStorage::iak_ecc_nist_p256`] when reading
/// the certificate NV index that usually accompanies this key.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::command::Context;
/// use rust_tpm::identity::{create_iak_ecc, default_iak_persistent};
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::StartupType;
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let (handle, persisted) = create_iak_ecc(&mut ctx, None)?;
/// assert!(!persisted);
/// let _ = handle;
///
/// let (persistent, persisted) =
///     create_iak_ecc(&mut ctx, Some(default_iak_persistent()))?;
/// assert!(persisted);
/// let _ = persistent;
/// # Ok(())
/// # }
/// ```
pub fn create_iak_ecc<T: Tcti>(
    ctx: &mut Context<T>,
    persist_to: Option<u32>,
) -> Result<(u32, bool)> {
    let primary = ctx.create_primary(
        Hierarchy::Endorsement,
        SensitiveCreate::default(),
        PrimaryTemplate::IakEccNistP256.to_public()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let handle = primary.object_handle.value();
    if let Some(persistent) = persist_to {
        ctx.evict_control(
            Provision::Owner,
            primary.object_handle,
            Persistent::new(persistent)?,
        )?;
        return Ok((persistent, true));
    }
    Ok((handle, false))
}

/// Create an IDevID ECC primary under endorsement.
///
/// `TPM2_CreatePrimary` uses the endorsement hierarchy. When `persist_to` is
/// set, `TPM2_EvictControl` stores the object there. Returns `(handle, persisted)`.
pub fn create_idevid_ecc<T: Tcti>(
    ctx: &mut Context<T>,
    persist_to: Option<u32>,
) -> Result<(u32, bool)> {
    let primary = ctx.create_primary(
        Hierarchy::Endorsement,
        SensitiveCreate::default(),
        PrimaryTemplate::IdevidEccNistP256.to_public()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let handle = primary.object_handle.value();
    if let Some(persistent) = persist_to {
        ctx.evict_control(
            Provision::Owner,
            primary.object_handle,
            Persistent::new(persistent)?,
        )?;
        return Ok((persistent, true));
    }
    Ok((handle, false))
}

/// Unpersist IAK/IDevID at `persistent` (`TPM2_EvictControl`).
pub fn unpersist_device_id<T: Tcti>(ctx: &mut Context<T>, persistent: u32) -> Result<()> {
    let p = Persistent::new(persistent)?;
    ctx.evict_control(Provision::Owner, ObjectHandle::from(persistent), p)
}

/// Suggested persistent handle for IAK.
pub fn default_iak_persistent() -> u32 {
    HANDLE_IAK_PERSISTENT
}

/// Suggested persistent handle for IDevID.
pub fn default_idevid_persistent() -> u32 {
    HANDLE_IDEVID_PERSISTENT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::types::{TPMA_OBJECT_IAK_SIGN, TPMA_OBJECT_SIGN_DEFAULT};
    use crate::tcti::Tcti;
    use crate::types::Marshal;

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("empty");
            self.i += 1;
            Ok(r)
        }
    }

    fn primary_ok(handle: u32, template: PrimaryTemplate) -> Vec<u8> {
        let public = template.to_public().unwrap();
        crate::tcti::mock::responses::create_primary_sessions(handle, &public).unwrap()
    }

    #[test]
    fn persistent_handles() {
        assert_eq!(default_iak_persistent(), 0x8102_0001);
        assert_eq!(default_idevid_persistent(), 0x8102_0000);
    }

    #[test]
    fn iak_and_idevid_templates_differ() {
        let iak = PrimaryTemplate::IakEccNistP256
            .to_public()
            .unwrap()
            .to_tpm_bytes();
        let idev = PrimaryTemplate::IdevidEccNistP256
            .to_public()
            .unwrap()
            .to_tpm_bytes();
        assert_ne!(iak, idev);
        assert!(
            iak.windows(4)
                .any(|w| w == TPMA_OBJECT_IAK_SIGN.to_be_bytes()),
            "IAK template missing restricted|sign attrs"
        );
        assert!(
            idev.windows(4)
                .any(|w| w == TPMA_OBJECT_SIGN_DEFAULT.to_be_bytes()),
            "IDevID template missing sign-default attrs"
        );
    }

    #[test]
    fn create_iak_transient() {
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                primary_ok(0x8000_00BB, PrimaryTemplate::IakEccNistP256),
                crate::tcti::mock::responses::success_empty(),
            ],
            i: 0,
        });
        let (h, p) = create_iak_ecc(&mut ctx, None).unwrap();
        assert_eq!(h, 0x8000_00BB);
        assert!(!p);
    }

    #[test]
    fn create_idevid_persisted() {
        let ev = crate::tcti::mock::responses::sessions_ok(1).unwrap();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                primary_ok(0x8000_00CC, PrimaryTemplate::IdevidEccNistP256),
                ev,
                crate::tcti::mock::responses::success_empty(),
            ],
            i: 0,
        });
        let (h, p) = create_idevid_ecc(&mut ctx, Some(HANDLE_IDEVID_PERSISTENT)).unwrap();
        assert_eq!(h, HANDLE_IDEVID_PERSISTENT);
        assert!(p);
    }
}
