//! X.509 certificate field summary (§2.6 parse layer).

use crate::command::error::{Error, Result};
use x509_parser::prelude::*;

/// Parsed certificate fields used by identity helpers / CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSummary {
    /// Subject DN (RFC 4514-ish string from parser).
    pub subject: String,
    /// Issuer DN.
    pub issuer: String,
    /// Not-before as Unix seconds (UTC).
    pub not_before_unix: i64,
    /// Not-after as Unix seconds (UTC).
    pub not_after_unix: i64,
    /// Subject public key algorithm OID string.
    pub spki_algorithm: String,
    /// Raw subject public key bit string bytes.
    pub spki_raw: Vec<u8>,
    /// True when the certificate carries a KeyUsage extension.
    pub key_usage_present: bool,
    /// KeyUsage digitalSignature bit (meaningful when `key_usage_present`).
    pub key_usage_digital_signature: bool,
    /// KeyUsage keyEncipherment bit.
    pub key_usage_key_encipherment: bool,
    /// KeyUsage keyAgreement bit.
    pub key_usage_key_agreement: bool,
}

/// Parse DER into a summary (PEM callers should run [`crate::abstraction::identity::pem_to_der`] first).
pub fn parse_certificate_summary(der: &[u8]) -> Result<CertificateSummary> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| Error::InvalidInput {
        reason: "invalid X.509 certificate DER",
    })?;
    let spki = &cert.tbs_certificate.subject_pki;
    let mut key_usage_present = false;
    let mut key_usage_digital_signature = false;
    let mut key_usage_key_encipherment = false;
    let mut key_usage_key_agreement = false;
    if let Ok(Some(ext)) = cert.key_usage() {
        key_usage_present = true;
        let ku = ext.value;
        key_usage_digital_signature = ku.digital_signature();
        key_usage_key_encipherment = ku.key_encipherment();
        key_usage_key_agreement = ku.key_agreement();
    }
    Ok(CertificateSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
        spki_algorithm: spki.algorithm.algorithm.to_id_string(),
        spki_raw: spki.subject_public_key.data.to_vec(),
        key_usage_present,
        key_usage_digital_signature,
        key_usage_key_encipherment,
        key_usage_key_agreement,
    })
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
    fn rejects_empty_and_garbage() {
        assert!(parse_certificate_summary(&[]).is_err());
        assert!(parse_certificate_summary(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn parses_self_signed_fixture() {
        let der = pem_to_der(SELF_SIGNED_PEM.as_bytes()).unwrap();
        let s = parse_certificate_summary(&der).unwrap();
        assert!(s.subject.contains("rust-tpm-test"));
        assert_eq!(s.subject, s.issuer);
        assert!(s.not_after_unix > s.not_before_unix);
        assert!(!s.spki_raw.is_empty());
    }
}
