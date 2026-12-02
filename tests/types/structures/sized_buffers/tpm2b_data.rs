use rust_tpm::{from_tpm_bytes, to_tpm_bytes, Data};

#[test]
fn tpm2b_data_roundtrip() {
    let d = Data::try_from(b"outsideInfo".as_slice()).expect("data");
    let bytes = to_tpm_bytes(&d);
    let back: Data = from_tpm_bytes(&bytes).expect("unmarshal");
    assert_eq!(d.as_bytes(), back.as_bytes());
}
