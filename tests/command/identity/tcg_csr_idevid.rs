//! TCG-CSR-IDEVID pack and parse (v1.10r9 §13.1).

use rust_tpm::abstraction::identity::{
    TcgCsrIdevId, TCG_CSR_IDEVID_CONTENT_VER, TCG_CSR_IDEVID_STRUCT_VER,
};
use rust_tpm::HashingAlgorithm;
use sha2::Digest;

fn sample() -> TcgCsrIdevId {
    let mut csr = TcgCsrIdevId {
        hash_alg: HashingAlgorithm::Sha256.id(),
        hash_sz: 32,
        prod_model: b"model-a".to_vec(),
        prod_serial: b"sn-1".to_vec(),
        prod_ca_data: Vec::new(),
        boot_event_log: b"log".to_vec(),
        ek_cert: b"\x30\x00".to_vec(),
        attest_pub: b"IAK".to_vec(),
        at_create_ticket: Vec::new(),
        at_certify_info: b"attest".to_vec(),
        at_certify_info_signature: b"asig".to_vec(),
        signing_pub: b"IDEV".to_vec(),
        sgn_certify_info: Vec::new(),
        sgn_certify_info_signature: Vec::new(),
        pad: Vec::new(),
        signature: vec![0x30, 0x03, 0x02, 0x01, 0x01],
    };
    csr.zero_pad();
    csr
}

#[test]
fn packs_section_13_1_layout_and_roundtrips() {
    let csr = sample();
    let wire = csr.to_bytes().unwrap();
    assert_eq!(
        u32::from_be_bytes(wire[0..4].try_into().unwrap()),
        TCG_CSR_IDEVID_STRUCT_VER
    );
    let contents = u32::from_be_bytes(wire[4..8].try_into().unwrap()) as usize;
    let sig_sz = u32::from_be_bytes(wire[8..12].try_into().unwrap()) as usize;
    assert_eq!(contents % 16, 0);
    assert_eq!(sig_sz, csr.signature.len());
    assert_eq!(wire.len(), 12 + contents + sig_sz);
    assert_eq!(
        u32::from_be_bytes(wire[12..16].try_into().unwrap()),
        TCG_CSR_IDEVID_CONTENT_VER
    );
    assert_eq!(u32::from_be_bytes(wire[16..20].try_into().unwrap()), 0x000B);
    assert_eq!(u32::from_be_bytes(wire[20..24].try_into().unwrap()), 32);
    // bootEvntLogSz sits after prodCaDataSz (header words 0..6, then boot at offset 24+12=36).
    assert_eq!(u32::from_be_bytes(wire[36..40].try_into().unwrap()), 3);

    let content = TcgCsrIdevId::signed_content(&wire).unwrap();
    assert_eq!(content.len(), contents);
    assert_eq!(&wire[12 + contents..], csr.signature.as_slice());

    let parsed = TcgCsrIdevId::from_bytes(&wire).unwrap();
    assert_eq!(parsed, csr);
    assert_eq!(parsed.to_bytes().unwrap(), wire);
    let content = TcgCsrIdevId::signed_content(&wire).unwrap();
    let digest = csr.content_digest().unwrap();
    assert_eq!(digest, sha2::Sha256::digest(&content[12..]).as_slice());
}

#[test]
fn keeps_nonzero_pad_and_omits_empty_payloads() {
    let mut csr = sample();
    csr.prod_ca_data.clear();
    csr.at_create_ticket.clear();
    csr.zero_pad();
    assert!(!csr.pad.is_empty());
    csr.pad.fill(0xA5);
    let wire = csr.to_bytes().unwrap();
    assert!(wire.ends_with(&csr.signature));
    let content = TcgCsrIdevId::signed_content(&wire).unwrap();
    assert!(content.ends_with(&csr.pad));
    assert_eq!(TcgCsrIdevId::from_bytes(&wire).unwrap().pad, csr.pad);
}

#[test]
fn rejects_bad_version_pad_hash_and_trailing_bytes() {
    let csr = sample();
    let mut wire = csr.to_bytes().unwrap();
    wire[0] = 0x02;
    assert!(TcgCsrIdevId::from_bytes(&wire).is_err());

    let mut bad_pad = sample();
    bad_pad.pad.pop();
    assert!(bad_pad.to_bytes().is_err());

    let mut bad_hash = sample();
    bad_hash.hash_sz = 20;
    assert!(bad_hash.to_bytes().is_err());

    let mut extra = csr.to_bytes().unwrap();
    extra.push(0);
    assert!(TcgCsrIdevId::from_bytes(&extra).is_err());
    assert!(TcgCsrIdevId::from_bytes(&[]).is_err());
    assert!(TcgCsrIdevId::from_bytes(&[0x01, 0x00, 0x01, 0x00]).is_err());
}

fn set_u32(wire: &mut [u8], at: usize, value: u32) {
    wire[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn get_u32(wire: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(wire[at..at + 4].try_into().unwrap())
}

/// Grow the pad on the wire by `extra` bytes, keeping `contents` and `padSz` consistent.
fn widen_pad(wire: &[u8], extra: usize) -> Vec<u8> {
    let contents = get_u32(wire, 4) as usize;
    let mut out = wire[..12 + contents].to_vec();
    out.resize(out.len() + extra, 0);
    out.extend_from_slice(&wire[12 + contents..]);
    set_u32(&mut out, 4, (contents + extra) as u32);
    let pad_sz = get_u32(&out, 72);
    set_u32(&mut out, 72, pad_sz + extra as u32);
    out
}

#[test]
fn rejects_wire_hash_fields_pad_length_and_oversize() {
    let wire = sample().to_bytes().unwrap();
    assert!(TcgCsrIdevId::from_bytes(&widen_pad(&wire, 0)).is_ok());

    for (offset, value) in [(20, 0), (20, 129), (16, 0x1234), (16, 0x0010)] {
        let mut bad = wire.clone();
        set_u32(&mut bad, offset, value);
        assert!(
            TcgCsrIdevId::from_bytes(&bad).is_err(),
            "offset {offset} value {value:#x}"
        );
    }

    assert!(TcgCsrIdevId::from_bytes(&widen_pad(&wire, 1)).is_err());
    assert!(TcgCsrIdevId::from_bytes(&widen_pad(&wire, 16)).is_err());

    let mut huge = wire.clone();
    huge.resize((1 << 20) + 1, 0);
    assert!(TcgCsrIdevId::from_bytes(&huge).is_err());
    let mut big = sample();
    big.boot_event_log = vec![0; 1 << 20];
    big.zero_pad();
    assert!(big.to_bytes().is_err());
}
