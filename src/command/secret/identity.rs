//! Identity provisioning: validate-then-persist for EK / IAK / IDevID.

use crate::command::context::Context;
use crate::command::error::{Error, Result};
use crate::command::identity::{
    create_ek_ecc, create_iak_ecc, create_idevid_ecc, parse_certificate_summary, pem_to_der,
    require_cert_pubkey_match, unpersist_device_id, unpersist_ek, verify_cert_path,
    CertificateSummary, HANDLE_EK_ECC_PERSISTENT,
};
use crate::command::identity::{default_iak_persistent, default_idevid_persistent};
use crate::tcti::Tcti;

/// Which default identity profile to prepare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    /// Endorsement key (ECC).
    EkEcc,
    /// Attestation key (IAK-style ECC signing).
    IakEcc,
    /// Device identity key (IDevID-style ECC signing).
    IdevidEcc,
}

/// How prepare should treat the default persistent handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityPersist {
    /// Leave a temporary object; do not EvictControl.
    Transient,
    /// Persist when empty or Name matches; fail on mismatch.
    Persist,
    /// After pre-persist checks, replace a mismatched occupant.
    ForceReplace,
}

/// Result after a successful prepare (object may be persistent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityReady {
    /// Kind prepared.
    pub kind: IdentityKind,
    /// Handle (persistent if persisted).
    pub handle: u32,
    /// Whether EvictControl persistence was performed.
    pub persisted: bool,
}

fn target_persistent(kind: IdentityKind) -> u32 {
    match kind {
        IdentityKind::EkEcc => HANDLE_EK_ECC_PERSISTENT,
        IdentityKind::IakEcc => default_iak_persistent(),
        IdentityKind::IdevidEcc => default_idevid_persistent(),
    }
}

/// Fail when leaf KeyUsage (if present) does not match the chosen identity profile.
pub fn require_identity_key_usage(kind: IdentityKind, summary: &CertificateSummary) -> Result<()> {
    if !summary.key_usage_present {
        return Ok(());
    }
    let ok = match kind {
        IdentityKind::EkEcc => {
            summary.key_usage_key_agreement || summary.key_usage_key_encipherment
        }
        IdentityKind::IakEcc | IdentityKind::IdevidEcc => summary.key_usage_digital_signature,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "certificate keyUsage does not match identity profile",
        })
    }
}

fn is_missing_handle(err: &Error) -> bool {
    use crate::command::error::ResponseCode;
    matches!(
        err,
        Error::Tpm { rc, .. }
            if rc.base() == ResponseCode::HANDLE
                || rc.raw() == crate::command::types::TPM_RC_HANDLE
    )
}

/// Post-step slot query after a force-replace mid-failure (§2.6).
fn query_persistent_slot<T: Tcti>(
    client: &mut Context<T>,
    persistent: u32,
    expected_name: Option<&[u8]>,
) -> &'static str {
    match client.read_public(persistent) {
        Ok(p) => {
            if let Some(exp) = expected_name {
                if p.name.as_bytes() == exp {
                    "persistent slot holds expected new Name"
                } else {
                    "persistent slot holds other object"
                }
            } else {
                "persistent slot occupied"
            }
        }
        Err(e) if is_missing_handle(&e) => "persistent slot empty",
        Err(_) => "cannot confirm persistent slot state",
    }
}

/// Create a temporary identity object, optionally verify certificate path, then persist.
///
/// On path-validation failure the temporary object is flushed and the persistent
/// slot is **not** newly occupied by this call.
///
/// When `persist` is [`IdentityPersist::Persist`] and the target handle is
/// occupied by a **mismatched** object, the call fails unless
/// [`IdentityPersist::ForceReplace`] is used. Force order: validate → remove
/// old → persist new; final state is always from a post-step query.
///
/// # Examples
///
/// Minimal call: create a transient IAK with no certificate checks.
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{prepare_identity_ecc, IdentityKind, IdentityPersist, StartupType};
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let ready = prepare_identity_ecc(
///     &mut ctx,
///     IdentityKind::IakEcc,
///     None,
///     &[],
///     &[],
///     0,
///     IdentityPersist::Transient,
/// )?;
/// assert!(!ready.persisted);
/// let _ = ready.handle;
/// # Ok(())
/// # }
/// ```
pub fn prepare_identity_ecc<T: Tcti>(
    client: &mut Context<T>,
    kind: IdentityKind,
    cert_pem_or_der: Option<&[u8]>,
    trust_anchors: &[&[u8]],
    intermediates: &[&[u8]],
    verify_time: i64,
    persist: IdentityPersist,
) -> Result<IdentityReady> {
    let (handle, _) = match kind {
        IdentityKind::EkEcc => create_ek_ecc(client, None)?,
        IdentityKind::IakEcc => create_iak_ecc(client, None)?,
        IdentityKind::IdevidEcc => create_idevid_ecc(client, None)?,
    };

    let mut temp_name: Option<Vec<u8>> = None;

    if let Some(cert) = cert_pem_or_der {
        let der = pem_to_der(cert)?;
        let summary = parse_certificate_summary(&der)?;
        if trust_anchors.is_empty() {
            let _ = client.flush_context(handle);
            return Err(Error::OutcomeUnknown {
                command: None,
                source: None,
                reason: "no trust anchor terminates the chain",
            });
        }
        if let Err(e) = verify_cert_path(&der, intermediates, trust_anchors, verify_time) {
            let _ = client.flush_context(handle);
            return Err(Error::OutcomeUnknown {
                command: None,
                source: None,
                reason: e.as_str(),
            });
        }
        if let Err(e) = require_identity_key_usage(kind, &summary) {
            let _ = client.flush_context(handle);
            return Err(e);
        }
        let pub_ = match client.read_public(handle) {
            Ok(p) => p,
            Err(e) => {
                let _ = client.flush_context(handle);
                return Err(e);
            }
        };
        temp_name = Some(pub_.name.as_bytes().to_vec());
        // Compare against TPM2B payload (skip size) and full blob.
        let tpm2b = pub_.out_public.to_tpm2b_bytes();
        let area = if tpm2b.len() >= 2 {
            &tpm2b[2..]
        } else {
            tpm2b.as_slice()
        };
        if let Err(e) = require_cert_pubkey_match(&der, area)
            .or_else(|_| require_cert_pubkey_match(&der, &tpm2b))
        {
            let _ = client.flush_context(handle);
            return Err(e);
        }
    }

    if persist == IdentityPersist::Transient {
        return Ok(IdentityReady {
            kind,
            handle,
            persisted: false,
        });
    }

    let persistent = target_persistent(kind);
    if temp_name.is_none() {
        match client.read_public(handle) {
            Ok(p) => temp_name = Some(p.name.as_bytes().to_vec()),
            Err(e) => {
                let _ = client.flush_context(handle);
                return Err(e);
            }
        }
    }
    let new_name = temp_name.expect("temp name");

    let existing = match client.read_public(persistent) {
        Ok(p) => Some(p),
        Err(e) if is_missing_handle(&e) => None,
        Err(e) => {
            let _ = client.flush_context(handle);
            return Err(e);
        }
    };

    if let Some(ref occ) = existing {
        if occ.name.as_bytes() == new_name.as_slice() {
            // Idempotent reuse: keep persistent object; flush temporary.
            let _ = client.flush_context(handle);
            return Ok(IdentityReady {
                kind,
                handle: persistent,
                persisted: true,
            });
        }
        if persist != IdentityPersist::ForceReplace {
            let _ = client.flush_context(handle);
            return Err(Error::OutcomeUnknown {
                command: None,
                source: None,
                reason: "persistent handle occupied by a mismatched object; request explicit replacement",
            });
        }
        // Force replace: (b) remove old.
        match unpersist_identity(client, kind) {
            Ok(()) => {}
            Err(Error::Tpm { .. }) => {
                let _ = client.flush_context(handle);
                // Old remains (known RC).
                return Err(Error::OutcomeUnknown {
                    command: None,
                    source: None,
                    reason: "force remove rejected; old persistent object remains",
                });
            }
            Err(Error::OutcomeUnknown { .. }) => {
                let _ = client.flush_context(handle);
                let state = query_persistent_slot(client, persistent, None);
                return Err(Error::OutcomeUnknown {
                    command: None,
                    source: None,
                    reason: match state {
                        "persistent slot empty" => {
                            "force remove outcome unknown; slot empty after query"
                        }
                        "cannot confirm persistent slot state" => {
                            "force remove outcome unknown; cannot confirm slot state"
                        }
                        _ => "force remove outcome unknown; old may still be present",
                    },
                });
            }
            Err(e) => {
                let _ = client.flush_context(handle);
                return Err(e);
            }
        }
        // (c) persist new.
        match client.evict_control(
            crate::command::tpmi::Provision::Owner,
            crate::command::handles::ObjectHandle::from(handle),
            crate::command::handles::Persistent::new(persistent)?,
        ) {
            Ok(()) => {
                // Confirm via query (not RC alone).
                let state = query_persistent_slot(client, persistent, Some(&new_name));
                if state != "persistent slot holds expected new Name" {
                    return Err(Error::OutcomeUnknown {
                        command: None,
                        source: None,
                        reason: state,
                    });
                }
                return Ok(IdentityReady {
                    kind,
                    handle: persistent,
                    persisted: true,
                });
            }
            Err(Error::Tpm { .. }) => {
                let _ = client.flush_context(handle);
                let state = query_persistent_slot(client, persistent, Some(&new_name));
                let reason = if state == "persistent slot empty" {
                    "force persist rejected; persistent slot empty — re-run to write new identity"
                } else {
                    state
                };
                return Err(Error::OutcomeUnknown {
                    command: None,
                    source: None,
                    reason,
                });
            }
            Err(Error::OutcomeUnknown { .. }) => {
                let state = query_persistent_slot(client, persistent, Some(&new_name));
                // Do not assert empty if response was lost after send.
                let reason = match state {
                    "persistent slot holds expected new Name" => {
                        "force persist outcome unknown; slot holds expected new Name"
                    }
                    "persistent slot empty" => {
                        "force persist outcome unknown; cannot treat empty as definitive without confirm"
                    }
                    other => other,
                };
                let _ = client.flush_context(handle);
                return Err(Error::OutcomeUnknown {
                    command: None,
                    source: None,
                    reason,
                });
            }
            Err(e) => {
                let _ = client.flush_context(handle);
                return Err(e);
            }
        }
    }

    // Empty slot: persist new.
    client.evict_control(
        crate::command::tpmi::Provision::Owner,
        crate::command::handles::ObjectHandle::from(handle),
        crate::command::handles::Persistent::new(persistent)?,
    )?;
    Ok(IdentityReady {
        kind,
        handle: persistent,
        persisted: true,
    })
}

/// Unpersist the default persistent handle for `kind` (`TPM2_EvictControl`).
///
/// Certificate NV is left in place.
pub fn unpersist_identity<T: Tcti>(client: &mut Context<T>, kind: IdentityKind) -> Result<()> {
    let h = target_persistent(kind);
    match kind {
        IdentityKind::EkEcc => unpersist_ek(client, h),
        IdentityKind::IakEcc | IdentityKind::IdevidEcc => unpersist_device_id(client, h),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::error::ResponseCode;
    use crate::command::identity::CertificateSummary;

    fn summary(present: bool, dig_sig: bool, encipher: bool, agree: bool) -> CertificateSummary {
        CertificateSummary {
            subject: "CN=t".into(),
            issuer: "CN=t".into(),
            not_before_unix: 0,
            not_after_unix: 1,
            spki_algorithm: "1.2.840.10045.2.1".into(),
            spki_raw: vec![],
            key_usage_present: present,
            key_usage_digital_signature: dig_sig,
            key_usage_key_encipherment: encipher,
            key_usage_key_agreement: agree,
        }
    }

    #[test]
    fn key_usage_and_persistent_targets() {
        assert!(require_identity_key_usage(
            IdentityKind::EkEcc,
            &summary(false, false, false, false)
        )
        .is_ok());
        assert!(require_identity_key_usage(
            IdentityKind::EkEcc,
            &summary(true, false, true, false)
        )
        .is_ok());
        assert!(require_identity_key_usage(
            IdentityKind::EkEcc,
            &summary(true, false, false, true)
        )
        .is_ok());
        assert!(require_identity_key_usage(
            IdentityKind::EkEcc,
            &summary(true, true, false, false)
        )
        .is_err());

        assert!(require_identity_key_usage(
            IdentityKind::IakEcc,
            &summary(true, true, false, false)
        )
        .is_ok());
        assert!(require_identity_key_usage(
            IdentityKind::IdevidEcc,
            &summary(true, false, false, false)
        )
        .is_err());

        assert_eq!(
            target_persistent(IdentityKind::EkEcc),
            HANDLE_EK_ECC_PERSISTENT
        );
        assert_eq!(
            target_persistent(IdentityKind::IakEcc),
            default_iak_persistent()
        );
        assert_eq!(
            target_persistent(IdentityKind::IdevidEcc),
            default_idevid_persistent()
        );

        let missing = Error::Tpm {
            rc: ResponseCode::HANDLE,
            command: crate::types::constants::CommandCode::from(
                crate::types::constants::TPM_CC_READ_PUBLIC,
            ),
        };
        assert!(is_missing_handle(&missing));
        assert!(!is_missing_handle(&Error::invalid("x")));
    }

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    fn tpm_rc_handle() -> Vec<u8> {
        crate::command::context::Header {
            tag: crate::command::types::TPM_ST_NO_SESSIONS,
            size: 10,
            code: crate::command::types::TPM_RC_HANDLE,
        }
        .to_bytes()
        .to_vec()
    }

    #[test]
    fn prepare_transient_and_persist_empty_slot() {
        use crate::command::structures::PrimaryTemplate;

        let public = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
        let ek =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00aa, &public).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![ek, flush.clone(), flush],
            i: 0,
        });
        let ready = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::EkEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::Transient,
        )
        .unwrap();
        assert_eq!(ready.handle, 0x8000_00aa);
        assert!(!ready.persisted);
        assert_eq!(ready.kind, IdentityKind::EkEcc);
        ctx.tr_close(ready.handle);

        let public = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let iak =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00bb, &public).unwrap();
        let rp = crate::tcti::mock::responses::read_public(&public).unwrap();
        let missing = tpm_rc_handle();
        let evict = crate::tcti::mock::responses::sessions_ok(1).unwrap();
        // EvictControl leaves the transient tracked as owned → Drop flushes it.
        let drop_flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![iak, rp, missing, evict, drop_flush],
            i: 0,
        });
        let ready = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::Persist,
        )
        .unwrap();
        assert_eq!(ready.handle, default_iak_persistent());
        assert!(ready.persisted);
        ctx.tr_close(0x8000_00bb);
        ctx.tr_close(ready.handle);
    }

    #[test]
    fn prepare_rejects_empty_trust_anchors_with_cert() {
        use crate::command::structures::PrimaryTemplate;

        let public = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
        let ek =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00cc, &public).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let cert = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/command/testdata/selfsigned.pem"),
        )
        .unwrap();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![ek, flush.clone(), flush],
            i: 0,
        });
        let err = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::EkEcc,
            Some(&cert),
            &[],
            &[],
            0,
            IdentityPersist::Transient,
        )
        .expect_err("empty anchors");
        assert!(matches!(err, Error::OutcomeUnknown { .. }));
    }

    #[test]
    fn query_persistent_slot_states() {
        use crate::command::structures::PublicBuilder;
        use crate::command::tpmi::EccCurve;

        let public = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let name = public.name().unwrap();
        let rp = crate::tcti::mock::responses::read_public(&public).unwrap();
        let missing = tpm_rc_handle();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                rp.clone(),
                rp,
                missing,
                crate::tcti::mock::responses::truncated_response(),
            ],
            i: 0,
        });
        assert_eq!(
            query_persistent_slot(&mut ctx, 0x8100_0001, Some(name.as_bytes())),
            "persistent slot holds expected new Name"
        );
        assert_eq!(
            query_persistent_slot(&mut ctx, 0x8100_0001, Some(&[0xff])),
            "persistent slot holds other object"
        );
        assert_eq!(
            query_persistent_slot(&mut ctx, 0x8100_0001, None),
            "persistent slot empty"
        );
        assert_eq!(
            query_persistent_slot(&mut ctx, 0x8100_0001, None),
            "cannot confirm persistent slot state"
        );
    }

    #[test]
    fn persist_rejects_mismatched_occupant_without_force() {
        use crate::command::structures::{PrimaryTemplate, PublicBuilder};
        use crate::command::tpmi::EccCurve;

        let new_pub = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let old_pub = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00d1, &new_pub).unwrap();
        let rp_new = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let rp_old = crate::tcti::mock::responses::read_public(&old_pub).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![created, rp_new, rp_old, flush.clone(), flush],
            i: 0,
        });
        let err = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::Persist,
        )
        .expect_err("mismatch without force");
        match err {
            Error::OutcomeUnknown { reason, .. } => {
                assert!(reason.contains("explicit replacement"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn force_replace_success_and_idempotent_reuse() {
        use crate::command::structures::{PrimaryTemplate, PublicBuilder};
        use crate::command::tpmi::EccCurve;

        let new_pub = PrimaryTemplate::IdevidEccNistP256.to_public().unwrap();
        let old_pub = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00e1, &new_pub).unwrap();
        let rp_new = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let rp_old = crate::tcti::mock::responses::read_public(&old_pub).unwrap();
        let ok = crate::tcti::mock::responses::sessions_ok(1).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                created,
                rp_new.clone(),
                rp_old,
                ok.clone(), // unpersist old
                ok,         // persist new
                rp_new,     // post-step query
                flush.clone(),
                flush,
            ],
            i: 0,
        });
        let ready = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IdevidEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::ForceReplace,
        )
        .unwrap();
        assert_eq!(ready.handle, default_idevid_persistent());
        assert!(ready.persisted);
        ctx.tr_close(0x8000_00e1);
        ctx.tr_close(ready.handle);

        // Idempotent: occupant Name matches new object → reuse persistent.
        let new_pub = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00e2, &new_pub).unwrap();
        let rp = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![created, rp.clone(), rp, flush.clone(), flush],
            i: 0,
        });
        let ready = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::Persist,
        )
        .unwrap();
        assert_eq!(ready.handle, default_iak_persistent());
        assert!(ready.persisted);
        ctx.tr_close(0x8000_00e2);
        ctx.tr_close(ready.handle);
    }

    #[test]
    fn force_replace_remove_tpm_and_unknown_errors() {
        use crate::command::structures::{PrimaryTemplate, PublicBuilder};
        use crate::command::tpmi::EccCurve;

        let new_pub = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let old_pub = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00f1, &new_pub).unwrap();
        let rp_new = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let rp_old = crate::tcti::mock::responses::read_public(&old_pub).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                created,
                rp_new,
                rp_old,
                crate::tcti::mock::responses::tpm_error_rc(0x101), // unpersist TPM failure
                flush.clone(),
                flush,
            ],
            i: 0,
        });
        let err = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::ForceReplace,
        )
        .expect_err("force remove tpm");
        match err {
            Error::OutcomeUnknown { reason, .. } => {
                assert!(reason.contains("force remove rejected"));
            }
            other => panic!("unexpected {other:?}"),
        }

        let new_pub = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let old_pub = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00f2, &new_pub).unwrap();
        let rp_new = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let rp_old = crate::tcti::mock::responses::read_public(&old_pub).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let missing = tpm_rc_handle();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                created,
                rp_new,
                rp_old,
                crate::tcti::mock::responses::truncated_response(), // unpersist OutcomeUnknown
                flush.clone(),                                      // flush temp
                missing,                                            // query → empty
                flush,
            ],
            i: 0,
        });
        let err = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::ForceReplace,
        )
        .expect_err("force remove unknown");
        match err {
            Error::OutcomeUnknown { reason, .. } => {
                assert!(reason.contains("force remove outcome unknown"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn force_replace_persist_tpm_error_queries_slot() {
        use crate::command::structures::{PrimaryTemplate, PublicBuilder};
        use crate::command::tpmi::EccCurve;

        let new_pub = PrimaryTemplate::IakEccNistP256.to_public().unwrap();
        let old_pub = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let created =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_00f3, &new_pub).unwrap();
        let rp_new = crate::tcti::mock::responses::read_public(&new_pub).unwrap();
        let rp_old = crate::tcti::mock::responses::read_public(&old_pub).unwrap();
        let ok = crate::tcti::mock::responses::sessions_ok(1).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let missing = tpm_rc_handle();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![
                created,
                rp_new,
                rp_old,
                ok,                                                // unpersist ok
                crate::tcti::mock::responses::tpm_error_rc(0x101), // persist fails
                flush.clone(),                                     // flush temp
                missing,                                           // query empty
                flush,
            ],
            i: 0,
        });
        let err = prepare_identity_ecc(
            &mut ctx,
            IdentityKind::IakEcc,
            None,
            &[],
            &[],
            0,
            IdentityPersist::ForceReplace,
        )
        .expect_err("force persist tpm");
        match err {
            Error::OutcomeUnknown { reason, .. } => {
                assert!(reason.contains("re-run to write new identity"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
