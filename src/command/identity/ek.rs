//! Endorsement key helpers (§2.6): create + optional persist.

use crate::command::context::Context;
use crate::command::error::Result;
use crate::command::handles::{ObjectHandle, Persistent};
use crate::command::identity::nv_indexes::HANDLE_EK_ECC_PERSISTENT;
use crate::command::structures::{Data, PcrSelectionList, PrimaryTemplate, SensitiveCreate};
use crate::command::tpmi::{Hierarchy, Provision};
use crate::tcti::Tcti;

/// Suggested persistent handle for the ECC EK (see [`HANDLE_EK_ECC_PERSISTENT`]).
#[must_use]
pub fn default_ek_ecc_persistent() -> u32 {
    HANDLE_EK_ECC_PERSISTENT
}

/// Create an EK-style ECC primary under endorsement and optionally persist it.
///
/// `TPM2_CreatePrimary` uses the endorsement hierarchy. When `persist_to` is
/// set, `TPM2_EvictControl` stores the object there. Returns `(handle, persisted)`.
///
/// Use [`crate::identity::IdentityStorage::ek_ecc_nist_p256_h2`] (or
/// [`crate::identity::IdentityStorage::for_primary_template`]) when you also need
/// the default certificate NV index for this profile.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::command::Context;
/// use rust_tpm::identity::{create_ek_ecc, default_ek_ecc_persistent};
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::StartupType;
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// // Transient object (flushed when the Context drops unless closed).
/// let (transient, persisted) = create_ek_ecc(&mut ctx, None)?;
/// assert!(!persisted);
/// let _ = transient;
///
/// // Or persist at the usual ECC EK handle.
/// let (persistent, persisted) =
///     create_ek_ecc(&mut ctx, Some(default_ek_ecc_persistent()))?;
/// assert!(persisted);
/// let _ = persistent;
/// # Ok(())
/// # }
/// ```
pub fn create_ek_ecc<T: Tcti>(
    ctx: &mut Context<T>,
    persist_to: Option<u32>,
) -> Result<(u32, bool)> {
    let primary = ctx.create_primary(
        Hierarchy::Endorsement,
        SensitiveCreate::default(),
        PrimaryTemplate::EkEccNistP256H2.to_public()?,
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

/// Unpersist an EK at `persistent` (`TPM2_EvictControl`).
pub fn unpersist_ek<T: Tcti>(ctx: &mut Context<T>, persistent: u32) -> Result<()> {
    let p = Persistent::new(persistent)?;
    ctx.evict_control(Provision::Owner, ObjectHandle::from(persistent), p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcti::Tcti;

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

    #[test]
    fn create_without_persist() {
        let public = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
        let ek =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00AA, &public).unwrap();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![ek, crate::tcti::mock::responses::success_empty()],
            i: 0,
        });
        let (h, persisted) = create_ek_ecc(&mut ctx, None).unwrap();
        assert_eq!(h, 0x8000_00AA);
        assert!(!persisted);
    }

    #[test]
    fn create_and_persist() {
        let public = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
        let ek =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00AA, &public).unwrap();
        let ev = crate::tcti::mock::responses::sessions_ok(1).unwrap();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                ek,
                ev.clone(),
                ev,
                crate::tcti::mock::responses::success_empty(),
            ],
            i: 0,
        });
        let (h, persisted) = create_ek_ecc(&mut ctx, Some(HANDLE_EK_ECC_PERSISTENT)).unwrap();
        assert_eq!(h, HANDLE_EK_ECC_PERSISTENT);
        assert!(persisted);
        unpersist_ek(&mut ctx, HANDLE_EK_ECC_PERSISTENT).unwrap();
    }
}
