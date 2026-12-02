use rust_tpm::marshal::{from_tpm_bytes, to_tpm_bytes};
use rust_tpm::{Digest, Marshal, Unmarshal};

#[test]
fn digest_roundtrip_via_facade() {
    let d = Digest::try_from(vec![0x11, 0x22, 0x33, 0x44]).expect("digest");
    let bytes = to_tpm_bytes(&d);
    let back: Digest = from_tpm_bytes(&bytes).expect("unmarshal");
    assert_eq!(d.as_bytes(), back.as_bytes());
    let _ = Marshal::to_tpm_bytes(&d);
    let _: Digest = Unmarshal::from_tpm_bytes(&bytes).expect("trait");
}
