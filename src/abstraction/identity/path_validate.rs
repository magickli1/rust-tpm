//! Certificate path-validation layer (§2.6): structural constraints + signature verify.

use x509_parser::prelude::*;

/// Path-validation failure reasons (stable short strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathValidateError {
    /// No trust anchor could terminate the chain.
    NoTrustAnchor,
    /// Leaf (or intermediate) outside validity window at `verify_time`.
    ExpiredOrNotYetValid,
    /// Intermediate missing `basicConstraints` cA=true.
    IntermediateNotCa,
    /// Intermediate `keyUsage` present but lacks `keyCertSign`.
    IntermediateMissingKeyCertSign,
    /// Critical extension the verifier does not handle.
    UnhandledCriticalExtension,
    /// Signature verification failed.
    BadSignature,
    /// Certificate DER could not be parsed.
    Parse,
}

impl PathValidateError {
    /// Static reason string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoTrustAnchor => "no trust anchor terminates the chain",
            Self::ExpiredOrNotYetValid => "certificate not valid at verification time",
            Self::IntermediateNotCa => "intermediate is not CA-capable (basicConstraints)",
            Self::IntermediateMissingKeyCertSign => "intermediate keyUsage lacks keyCertSign",
            Self::UnhandledCriticalExtension => "unhandled critical extension on the path",
            Self::BadSignature => "signature verification failed",
            Self::Parse => "certificate DER parse failed",
        }
    }
}

impl std::fmt::Display for PathValidateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, PathValidateError> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c)
        .map_err(|_| PathValidateError::Parse)
}

fn check_time(cert: &X509Certificate<'_>, at: i64) -> Result<(), PathValidateError> {
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    if at < nb || at > na {
        return Err(PathValidateError::ExpiredOrNotYetValid);
    }
    Ok(())
}

fn check_critical_extensions(cert: &X509Certificate<'_>) -> Result<(), PathValidateError> {
    // OIDs of extensions this verifier *understands*; a *critical* extension
    // with any other OID fails closed. NOTE: `2.5.29.37` (ExtendedKeyUsage)
    // is in the known set only so a critical EKU does not reject the
    // certificate; its OID values are NOT semantically checked (no EKU
    // purpose matching, e.g. `serverAuth`/`clientAuth` are not enforced).
    // See `verify_cert_path` `# Limits`. No full EKU engine is implemented.
    const KNOWN: &[&str] = &[
        "2.5.29.19", // basicConstraints
        "2.5.29.15", // keyUsage
        "2.5.29.14", // subjectKeyIdentifier
        "2.5.29.35", // authorityKeyIdentifier
        "2.5.29.37", // extendedKeyUsage (known; no semantic purpose matching)
        "2.5.29.17", // subjectAltName
    ];
    for ext in cert.extensions() {
        if ext.critical {
            let oid = ext.oid.to_id_string();
            if !KNOWN.iter().any(|k| *k == oid) {
                return Err(PathValidateError::UnhandledCriticalExtension);
            }
        }
    }
    Ok(())
}

fn intermediate_is_ca(cert: &X509Certificate<'_>) -> Result<(), PathValidateError> {
    let bc = cert
        .basic_constraints()
        .map_err(|_| PathValidateError::Parse)?;
    let Some(ext) = bc else {
        return Err(PathValidateError::IntermediateNotCa);
    };
    if !ext.value.ca {
        return Err(PathValidateError::IntermediateNotCa);
    }
    if let Ok(Some(ku)) = cert.key_usage() {
        if !ku.value.key_cert_sign() {
            return Err(PathValidateError::IntermediateMissingKeyCertSign);
        }
    }
    Ok(())
}

/// Verify `leaf` against `trust_anchors`, optionally using `intermediates` for chain building.
///
/// `verify_time` is Unix seconds (UTC). Signature checks use `x509-verify` (+ RustCrypto);
/// structural path constraints are enforced in this module.
///
/// # Limits
///
/// - Chains are at most **leaf → one intermediate → trust anchor** (or leaf → anchor).
///   **Longer-than-one-intermediate stacks are not walked** and fail with
///   [`PathValidateError::NoTrustAnchor`]; this is documented and tested as
///   unsupported (single-level intermediate support only).
/// - On **every** path, including leaf → intermediate → trust anchor, **each**
///   certificate in the path — leaf, intermediate, and **trust anchor** — is
///   checked for validity time at `verify_time`
///   ([`PathValidateError::ExpiredOrNotYetValid`]) and for unhandled critical
///   extensions ([`PathValidateError::UnhandledCriticalExtension`]).
///   Trust-anchor validity-time and critical-extension checks are **not**
///   skipped when an intermediate is present; they are enforced identically on
///   the direct leaf → anchor and intermediate paths.
/// - Critical extensions whose OIDs appear in the known set are accepted;
///   unknown critical OIDs fail. Known set: `basicConstraints` `2.5.29.19`,
///   `keyUsage` `2.5.29.15`, `subjectKeyIdentifier` `2.5.29.14`,
///   `authorityKeyIdentifier` `2.5.29.35`, **`extendedKeyUsage` `2.5.29.37`**,
///   `subjectAltName` `2.5.29.17`.
/// - **EKU `2.5.29.37` is in the known set without semantic purpose matching**:
///   a *critical* EKU extension does not fail, but its OID values are not
///   checked against a purpose (no `serverAuth`/`clientAuth`/etc. matching).
///   No full EKU engine is implemented.
///
/// # Examples
///
/// Self-signed leaf used as its own trust anchor (offline; no TPM):
///
/// ```
/// use rust_tpm::abstraction::identity::{
///     parse_certificate_summary, pem_to_der, verify_cert_path,
/// };
///
/// let pem = include_str!(concat!(
///     env!("CARGO_MANIFEST_DIR"),
///     "/tests/command/testdata/selfsigned.pem"
/// ));
/// let der = pem_to_der(pem.as_bytes()).unwrap();
/// let summary = parse_certificate_summary(&der).unwrap();
/// let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
/// verify_cert_path(&der, &[], &[&der], mid).unwrap();
/// ```
pub fn verify_cert_path(
    leaf_der: &[u8],
    intermediates: &[&[u8]],
    trust_anchors: &[&[u8]],
    verify_time: i64,
) -> Result<(), PathValidateError> {
    if trust_anchors.is_empty() {
        return Err(PathValidateError::NoTrustAnchor);
    }
    let leaf = parse_cert(leaf_der)?;
    check_time(&leaf, verify_time)?;
    check_critical_extensions(&leaf)?;

    for anchor in trust_anchors {
        if *anchor == leaf_der {
            return verify_signature_against(leaf_der, leaf_der);
        }
        let a = parse_cert(anchor)?;
        check_time(&a, verify_time)?;
        check_critical_extensions(&a)?;
        if leaf.issuer() == a.subject() {
            return verify_signature_against(leaf_der, anchor);
        }
    }

    for inter in intermediates {
        let ic = parse_cert(inter)?;
        check_time(&ic, verify_time)?;
        check_critical_extensions(&ic)?;
        intermediate_is_ca(&ic)?;
        if leaf.issuer() != ic.subject() {
            continue;
        }
        for anchor in trust_anchors {
            let a = parse_cert(anchor)?;
            // Re-check on the intermediate path so trust-anchor time/extensions
            // stay enforced even if the direct-issuer loop did not return.
            check_time(&a, verify_time)?;
            check_critical_extensions(&a)?;
            if ic.issuer() == a.subject() || *inter == *anchor {
                verify_signature_against(leaf_der, inter)?;
                if *inter != *anchor {
                    verify_signature_against(inter, anchor)?;
                }
                return Ok(());
            }
        }
    }

    Err(PathValidateError::NoTrustAnchor)
}

fn verify_signature_against(cert_der: &[u8], issuer_der: &[u8]) -> Result<(), PathValidateError> {
    use x509_verify::der::Decode;
    use x509_verify::x509_cert::Certificate;
    use x509_verify::{VerifyInfo, VerifyingKey};

    let issuer = Certificate::from_der(issuer_der).map_err(|_| PathValidateError::Parse)?;
    let cert = Certificate::from_der(cert_der).map_err(|_| PathValidateError::Parse)?;
    let key = VerifyingKey::try_from(&issuer).map_err(|_| PathValidateError::BadSignature)?;
    let info = VerifyInfo::try_from(&cert).map_err(|_| PathValidateError::BadSignature)?;
    key.verify(info)
        .map_err(|_| PathValidateError::BadSignature)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abstraction::identity::pem::pem_to_der;

    const SELF_SIGNED_PEM: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/command/testdata/selfsigned.pem"
    ));

    #[test]
    fn empty_anchors_fail() {
        assert_eq!(
            verify_cert_path(&[0x30, 0x00], &[], &[], 0),
            Err(PathValidateError::NoTrustAnchor)
        );
    }

    #[test]
    fn self_signed_as_anchor_succeeds() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&der).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        verify_cert_path(&der, &[], &[&der], mid).expect("self-signed trust");
    }

    #[test]
    fn self_signed_expired_fails() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let err = verify_cert_path(&der, &[], &[&der], 0).unwrap_err();
        assert_eq!(err, PathValidateError::ExpiredOrNotYetValid);
    }

    #[test]
    fn display_covers_variants() {
        for e in [
            PathValidateError::NoTrustAnchor,
            PathValidateError::ExpiredOrNotYetValid,
            PathValidateError::IntermediateNotCa,
            PathValidateError::IntermediateMissingKeyCertSign,
            PathValidateError::UnhandledCriticalExtension,
            PathValidateError::BadSignature,
            PathValidateError::Parse,
        ] {
            assert!(!e.to_string().is_empty());
            assert!(!e.as_str().is_empty());
        }
    }

    #[test]
    fn garbage_leaf_with_anchor_is_parse_or_sig_fail() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&der).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        let err = verify_cert_path(&[0x30, 0x03, 0x01, 0x01, 0x00], &[], &[&der], mid).unwrap_err();
        assert!(matches!(
            err,
            PathValidateError::Parse
                | PathValidateError::BadSignature
                | PathValidateError::NoTrustAnchor
        ));
    }

    #[test]
    fn intermediate_list_without_matching_issuer_fails() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&der).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        // Leaf is self-signed; passing a second copy as "intermediate" only, empty useful anchors → NoTrustAnchor
        // when anchors don't match issuer path. Use unrelated garbage anchor.
        let bad_anchor = [0x30u8, 0x03, 0x01, 0x01, 0xff];
        let err = verify_cert_path(&der, &[&der], &[&bad_anchor], mid).unwrap_err();
        assert!(matches!(
            err,
            PathValidateError::Parse
                | PathValidateError::NoTrustAnchor
                | PathValidateError::BadSignature
        ));
    }

    #[test]
    fn chain_via_proper_intermediate_succeeds() {
        let ca = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/ca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let inter = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/inter-ca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let leaf = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/leaf-via-inter.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&leaf).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        verify_cert_path(&leaf, &[&inter], &[&ca], mid).expect("ECC chain");
    }

    #[test]
    fn intermediate_not_ca_fails() {
        let ca = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/ca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let inter = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/inter-noca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let leaf = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/leaf-via-noca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&leaf).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        let err = verify_cert_path(&leaf, &[&inter], &[&ca], mid).unwrap_err();
        assert_eq!(err, PathValidateError::IntermediateNotCa);
    }

    #[test]
    fn leaf_expired_at_verify_time_fails() {
        let ca = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/ca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let leaf = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/leaf.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&leaf).unwrap();
        let after = summary.not_after_unix + 86_400;
        let err = verify_cert_path(&leaf, &[], &[&ca], after).unwrap_err();
        assert_eq!(err, PathValidateError::ExpiredOrNotYetValid);
    }

    #[test]
    fn intermediate_only_in_candidates_without_anchor_fails() {
        let inter = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/inter-ca.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let leaf = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/leaf-via-inter.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&leaf).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        // Case A: intermediate only as candidate, empty anchors
        assert_eq!(
            verify_cert_path(&leaf, &[&inter], &[], mid),
            Err(PathValidateError::NoTrustAnchor)
        );
        // Case B: same intermediate placed in trust-anchor set
        verify_cert_path(&leaf, &[], &[&inter], mid).expect("trust intermediate explicitly");
    }

    #[test]
    fn intermediate_missing_key_cert_sign_fails() {
        // Case E: CA:TRUE intermediate whose keyUsage omits keyCertSign.
        let ca = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/ca-case-e.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let inter = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/inter-nokeycertsign.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let leaf = pem_to_der(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/command/testdata/leaf-via-nokeycertsign.pem"
            ))
            .as_bytes(),
        )
        .unwrap();
        let summary = crate::abstraction::identity::parse_certificate_summary(&leaf).unwrap();
        let mid = (summary.not_before_unix + summary.not_after_unix) / 2;
        let err = verify_cert_path(&leaf, &[&inter], &[&ca], mid).unwrap_err();
        assert_eq!(err, PathValidateError::IntermediateMissingKeyCertSign);
    }
}
