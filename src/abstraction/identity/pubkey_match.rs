//! Leaf certificate public-key consistency with a TPM object Name/public blob (§2.6).

use crate::abstraction::identity::parse_certificate_summary;
use crate::command::error::{Error, Result};

/// Return true when the certificate SPKI bytes appear inside `tpm_public_area`
/// (TPMT_PUBLIC / TPM2B_PUBLIC payload without size prefix is acceptable).
pub fn cert_spki_matches_tpm_public(cert_der: &[u8], tpm_public_area: &[u8]) -> Result<bool> {
    let summary = parse_certificate_summary(cert_der)?;
    if summary.spki_raw.is_empty() {
        return Err(Error::InvalidInput {
            reason: "certificate SPKI empty",
        });
    }
    Ok(tpm_public_area
        .windows(summary.spki_raw.len())
        .any(|w| w == summary.spki_raw.as_slice())
        || tpm_public_area == summary.spki_raw.as_slice())
}

/// Fail when the certificate SPKI does not match the TPM public area.
pub fn require_cert_pubkey_match(cert_der: &[u8], tpm_public_area: &[u8]) -> Result<()> {
    if cert_spki_matches_tpm_public(cert_der, tpm_public_area)? {
        Ok(())
    } else {
        Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "certificate pubkey mismatch vs TPM object",
        })
    }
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
    fn match_and_mismatch() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let summary = parse_certificate_summary(&der).unwrap();
        assert!(cert_spki_matches_tpm_public(&der, &summary.spki_raw).unwrap());
        assert!(!cert_spki_matches_tpm_public(&der, &[0u8; 32]).unwrap());
        assert!(require_cert_pubkey_match(&der, &[1, 2, 3]).is_err());
    }
}
