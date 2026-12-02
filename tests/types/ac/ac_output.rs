use rust_tpm::types::ac::AcOutput;
use rust_tpm::{from_tpm_bytes, to_tpm_bytes};

#[test]
fn ac_output_roundtrip() {
    let ac = AcOutput { tag: 1, data: 0x20 };
    let bytes = to_tpm_bytes(&ac);
    let back: AcOutput = from_tpm_bytes(&bytes).expect("unmarshal");
    assert_eq!(back, ac);
}
