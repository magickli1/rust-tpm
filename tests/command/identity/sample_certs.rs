//! Committed IAK and IDevID sample certificates.

use rust_tpm::abstraction::identity::{
    parse_certificate_summary, pem_to_der, split_concatenated_der,
};

#[test]
fn sample_iak_and_idevid_certs_parse_with_digital_signature() {
    let iak = pem_to_der(include_str!("../testdata/iak-sample.pem").as_bytes()).unwrap();
    let idev = pem_to_der(include_str!("../testdata/idevid-sample.pem").as_bytes()).unwrap();
    for (der, name) in [(&iak, "iak-sample"), (&idev, "idevid-sample")] {
        let summary = parse_certificate_summary(der).unwrap();
        assert!(summary.subject.contains(name), "{}", summary.subject);
        assert_eq!(summary.subject, summary.issuer);
        assert!(summary.key_usage_present);
        assert!(summary.key_usage_digital_signature);
    }
    let mut both = iak.clone();
    both.extend_from_slice(&idev);
    assert_eq!(split_concatenated_der(&both).unwrap().len(), 2);
}
