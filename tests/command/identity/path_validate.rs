//! Public `rust_tpm::abstraction::identity::verify_cert_path` coverage.

use rust_tpm::abstraction::identity::{
    parse_certificate_summary, verify_cert_path, PathValidateError,
};

fn pem(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/command/testdata")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    rust_tpm::abstraction::identity::pem_to_der(&bytes).expect("pem_to_der")
}

fn mid_of(der: &[u8]) -> i64 {
    let s = parse_certificate_summary(der).unwrap();
    (s.not_before_unix + s.not_after_unix) / 2
}

#[test]
fn verify_cert_path_empty_anchors_fails() {
    assert_eq!(
        verify_cert_path(&[0x30, 0x00], &[], &[], 0),
        Err(PathValidateError::NoTrustAnchor)
    );
}

#[test]
fn verify_cert_path_self_signed_happy_and_bad_time() {
    let leaf = pem("selfsigned.pem");
    let mid = mid_of(&leaf);
    verify_cert_path(&leaf, &[], &[&leaf], mid).expect("self-signed ok");
    assert_eq!(
        verify_cert_path(&leaf, &[], &[&leaf], 0),
        Err(PathValidateError::ExpiredOrNotYetValid)
    );
}

#[test]
fn verify_cert_path_direct_leaf_to_ca() {
    let ca = pem("ca.pem");
    let leaf = pem("leaf.pem");
    let mid = mid_of(&leaf);
    verify_cert_path(&leaf, &[], &[&ca], mid).expect("leaf→ca");
}

#[test]
fn verify_cert_path_leaf_expired_at_verify_time() {
    let ca = pem("ca.pem");
    let leaf = pem("leaf.pem");
    let after = parse_certificate_summary(&leaf).unwrap().not_after_unix + 86_400;
    assert_eq!(
        verify_cert_path(&leaf, &[], &[&ca], after),
        Err(PathValidateError::ExpiredOrNotYetValid)
    );
}

#[test]
fn verify_cert_path_chain_via_intermediate() {
    let ca = pem("ca.pem");
    let inter = pem("inter-ca.pem");
    let leaf = pem("leaf-via-inter.pem");
    let mid = mid_of(&leaf);
    verify_cert_path(&leaf, &[&inter], &[&ca], mid).expect("leaf→inter→ca");
}

#[test]
fn verify_cert_path_intermediate_not_ca_fails() {
    let ca = pem("ca.pem");
    let inter = pem("inter-noca.pem");
    let leaf = pem("leaf-via-noca.pem");
    let mid = mid_of(&leaf);
    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[&ca], mid),
        Err(PathValidateError::IntermediateNotCa)
    );
}

#[test]
fn verify_cert_path_intermediate_missing_key_cert_sign_fails() {
    let ca = pem("ca-case-e.pem");
    let inter = pem("inter-nokeycertsign.pem");
    let leaf = pem("leaf-via-nokeycertsign.pem");
    let mid = mid_of(&leaf);
    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[&ca], mid),
        Err(PathValidateError::IntermediateMissingKeyCertSign)
    );
}

#[test]
fn verify_cert_path_intermediate_without_anchor_fails() {
    let inter = pem("inter-ca.pem");
    let leaf = pem("leaf-via-inter.pem");
    let mid = mid_of(&leaf);
    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[], mid),
        Err(PathValidateError::NoTrustAnchor)
    );
}

#[test]
fn verify_cert_path_trust_intermediate_as_anchor() {
    let inter = pem("inter-ca.pem");
    let leaf = pem("leaf-via-inter.pem");
    let mid = mid_of(&leaf);
    verify_cert_path(&leaf, &[], &[&inter], mid).expect("inter as anchor");
}

#[test]
fn verify_cert_path_garbage_leaf_fails() {
    let ca = pem("ca.pem");
    let mid = mid_of(&ca);
    let err = verify_cert_path(&[0x30, 0x03, 0x01, 0x01, 0x00], &[], &[&ca], mid).unwrap_err();
    assert!(
        matches!(
            err,
            PathValidateError::Parse
                | PathValidateError::BadSignature
                | PathValidateError::NoTrustAnchor
        ),
        "{err:?}"
    );
}

#[test]
fn verify_cert_path_display_covers_variants() {
    for e in [
        PathValidateError::NoTrustAnchor,
        PathValidateError::ExpiredOrNotYetValid,
        PathValidateError::IntermediateNotCa,
        PathValidateError::IntermediateMissingKeyCertSign,
        PathValidateError::UnhandledCriticalExtension,
        PathValidateError::BadSignature,
        PathValidateError::Parse,
    ] {
        assert!(!e.as_str().is_empty());
        assert!(!e.to_string().is_empty());
    }
}

// ---------------------------------------------------------------------------
// CODE_REVIEW item #9: trust-anchor validity-time + critical-extension checks
// must run on the intermediate (leaf -> inter -> anchor) path, not only on the
// direct leaf -> anchor path.
// ---------------------------------------------------------------------------

/// `(not_before_unix, not_after_unix)` for a DER certificate.
fn window(der: &[u8]) -> (i64, i64) {
    let s = parse_certificate_summary(der).unwrap();
    (s.not_before_unix, s.not_after_unix)
}

fn assert_valid_at(der: &[u8], t: i64, what: &str) {
    let (nb, na) = window(der);
    assert!(
        nb <= t && t <= na,
        "{what} must itself be valid at t={t} (nb={nb}, na={na})"
    );
}

#[test]
fn verify_cert_path_via_intermediate_expired_anchor_fails() {
    // Reuse the existing ECC chain: root `ca` -> `inter-ca` -> `leaf-via-inter`.
    let ca = pem("ca.pem");
    let inter = pem("inter-ca.pem");
    let leaf = pem("leaf-via-inter.pem");

    let (_, ca_not_after) = window(&ca);
    // `ca` (anchor) notAfter is 15s before leaf/inter notAfter; pick a time
    // that is inside leaf+inter validity but past anchor notAfter.
    let t = ca_not_after + 1;
    assert_valid_at(&leaf, t, "leaf");
    assert_valid_at(&inter, t, "intermediate");
    let (ca_nb, ca_na) = window(&ca);
    assert!(
        t > ca_na && t >= ca_nb,
        "anchor itself must be expired at t={t}"
    );

    // Sanity: chain validates inside the full common window...
    let mid = mid_of(&leaf);
    verify_cert_path(&leaf, &[&inter], &[&ca], mid).expect("leaf->inter->ca valid in-window");

    // ...but fails once the trust anchor is expired, even though
    // leaf+intermediate remain valid at `t`. Anchor checks on the
    // intermediate path are NOT skipped.
    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[&ca], t),
        Err(PathValidateError::ExpiredOrNotYetValid)
    );
}

#[test]
fn verify_cert_path_via_intermediate_not_yet_valid_anchor_fails() {
    // Generated minimal chain (tests/command/testdata/notyet-*.pem):
    // anchor notBefore=2030 > inter/leaf notBefore=2020. At t inside
    // leaf+inter validity but before anchor notBefore, only the anchor
    // is not yet valid.
    let anchor = pem("notyet-anchor.pem");
    let inter = pem("notyet-inter.pem");
    let leaf = pem("notyet-leaf.pem");

    let (anchor_nb, anchor_na) = window(&anchor);
    let t = anchor_nb - 1;
    assert_valid_at(&leaf, t, "leaf");
    assert_valid_at(&inter, t, "intermediate");
    assert!(
        t < anchor_nb && t <= anchor_na,
        "anchor itself must not be valid at t={t}"
    );

    // Sanity: inside the anchor window the same chain validates.
    // `anchor_nb` is inclusive; leaf+intermediate are valid at that time too.
    verify_cert_path(&leaf, &[&inter], &[&anchor], anchor_nb).expect("leaf->inter->anchor valid");

    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[&anchor], t),
        Err(PathValidateError::ExpiredOrNotYetValid)
    );
}

#[test]
fn verify_cert_path_via_intermediate_unknown_critical_anchor_fails() {
    // Generated minimal chain (tests/command/testdata/unknown-critical-*.pem):
    // trust anchor carries an unknown *critical* extension OID
    // (1.3.6.1.4.1.99999.1). Validity + signatures are fine; the unknown
    // critical extension on the anchor must fail closed on the
    // intermediate (leaf -> inter -> anchor) path.
    let anchor = pem("unknown-critical-anchor.pem");
    let inter = pem("unknown-critical-inter.pem");
    let leaf = pem("unknown-critical-leaf.pem");
    let t = mid_of(&leaf);
    assert_valid_at(&anchor, t, "anchor");
    assert_valid_at(&inter, t, "intermediate");

    assert_eq!(
        verify_cert_path(&leaf, &[&inter], &[&anchor], t),
        Err(PathValidateError::UnhandledCriticalExtension)
    );
}

// ---------------------------------------------------------------------------
// CODE_REVIEW item #9: chains longer than leaf -> one intermediate -> anchor
// are not walked (documented `# Limits`, tested unsupported).
// ---------------------------------------------------------------------------

#[test]
fn verify_cert_path_two_intermediates_unsupported() {
    // Generated minimal chain (tests/command/testdata/two-inter-*.pem):
    // root -> inter1 -> inter2 -> leaf. Signature-valid, but only a single
    // intermediate level is walked, so leaf -> inter1 -> inter2 -> root
    // cannot terminate at the root.
    let root = pem("two-inter-root.pem");
    let inter1 = pem("two-inter-1.pem");
    let inter2 = pem("two-inter-2.pem");
    let leaf = pem("two-inter-leaf.pem");
    let t = mid_of(&leaf);

    // Control: a *single* intermediate + anchor on the second level works
    // (leaf -> inter2 -> inter1-as-anchor), proving signatures are intact.
    verify_cert_path(&leaf, &[&inter2], &[&inter1], t)
        .expect("single intermediate + anchor is supported");

    // Longer-than-one-intermediate stack against the real root is NOT walked.
    assert_eq!(
        verify_cert_path(&leaf, &[&inter1, &inter2], &[&root], t),
        Err(PathValidateError::NoTrustAnchor)
    );
}
