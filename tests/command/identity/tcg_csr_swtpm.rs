//! TPM-backed TCG-CSR-IDEVID against live swtpm, checked with the TPM's own verifier.

use crate::common::SwtpmInstance;
use rust_tpm::abstraction::identity::{
    create_tcg_csr_idevid, IakCreation, TcgCsrIdevId, TcgCsrIdevIdRequest,
};
use rust_tpm::command::CreateOptions;
use rust_tpm::types::{Attest, AttestInfo, EccParameter};
use rust_tpm::{
    Context, Digest, HashingAlgorithm, Hierarchy, PrimaryTemplate, Public, Signature, StartupType,
    SwtpmTcti, Unmarshal,
};
use sha2::{Digest as _, Sha256};
use x509_parser::asn1_rs::{Any, FromDer};

fn sha256(data: &[u8]) -> Digest {
    Digest::try_from(Sha256::digest(data).to_vec()).unwrap()
}

fn der_children(der: &[u8]) -> Vec<Any<'_>> {
    let (rest, outer) = Any::from_der(der).unwrap();
    assert!(rest.is_empty());
    let mut body = outer.data;
    let mut out = Vec::new();
    while !body.is_empty() {
        let (rest, child) = Any::from_der(body).unwrap();
        out.push(child);
        body = rest;
    }
    out
}

/// Rebuild the ECDSA `TPMT_SIGNATURE` from the DER CSR signature.
fn ecdsa_from_der(der: &[u8]) -> Signature {
    let outer = der_children(der);
    assert_eq!(outer.len(), 2);
    let ints = der_children(&outer[1].data[1..]);
    let scalar = |any: &Any<'_>| {
        let mut v = any.data.to_vec();
        while v.len() > 32 && v[0] == 0 {
            v.remove(0);
        }
        let mut padded = vec![0; 32 - v.len()];
        padded.extend(v);
        EccParameter::try_from(padded).unwrap()
    };
    Signature::Ecc {
        scheme: 0x0018,
        hash: HashingAlgorithm::Sha256,
        r: scalar(&ints[0]),
        s: scalar(&ints[1]),
    }
}

fn attest_body(sized: &[u8]) -> &[u8] {
    assert_eq!(
        usize::from(u16::from_be_bytes([sized[0], sized[1]])),
        sized.len() - 2
    );
    &sized[2..]
}

#[test]
fn single_pass_csr_signatures_verify_on_the_same_tpm() {
    let swtpm = SwtpmInstance::start();
    let mut ctx = Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).unwrap());
    ctx.startup(StartupType::Clear).unwrap();

    let iak = ctx
        .create_primary(
            Hierarchy::Endorsement,
            PrimaryTemplate::IakEccNistP256.to_public().unwrap(),
            CreateOptions::default(),
        )
        .unwrap();
    let idevid = ctx
        .create_primary(
            Hierarchy::Endorsement,
            PrimaryTemplate::IdevidEccNistP256.to_public().unwrap(),
            CreateOptions::default(),
        )
        .unwrap();
    let request = TcgCsrIdevIdRequest {
        hash_alg: HashingAlgorithm::Sha256,
        prod_model: b"model-a".to_vec(),
        prod_serial: b"sn-1".to_vec(),
        prod_ca_data: Vec::new(),
        boot_event_log: vec![0x5a; 1500],
        ek_cert: vec![0x30, 0x00],
        iak: iak.object_handle,
        idevid: Some(idevid.object_handle),
        iak_creation: Some(IakCreation {
            creation_hash: iak.creation_hash.clone(),
            creation_ticket: iak.creation_ticket.clone(),
        }),
    };
    let csr = create_tcg_csr_idevid(&mut ctx, &request).unwrap();

    let wire = csr.to_bytes().unwrap();
    assert_eq!(TcgCsrIdevId::from_bytes(&wire).unwrap(), csr);
    assert_eq!(
        Public::from_tpm_bytes(&csr.attest_pub).unwrap(),
        iak.out_public
    );
    assert_eq!(
        Public::from_tpm_bytes(&csr.signing_pub).unwrap(),
        idevid.out_public
    );

    let creation = Attest::from_tpm_bytes(attest_body(&csr.at_certify_info)).unwrap();
    assert!(matches!(
        creation.attested(),
        AttestInfo::Creation { object_name, creation_hash }
            if object_name.eq(&iak.name) && creation_hash.eq(&iak.creation_hash)
    ));
    ctx.verify_signature(
        iak.object_handle,
        sha256(creation.as_bytes()),
        Signature::from_tpm_bytes(&csr.at_certify_info_signature).unwrap(),
    )
    .unwrap();

    let certify = Attest::from_tpm_bytes(attest_body(&csr.sgn_certify_info)).unwrap();
    assert!(matches!(
        certify.attested(),
        AttestInfo::Certify { name, .. } if name.eq(&idevid.name)
    ));
    ctx.verify_signature(
        iak.object_handle,
        sha256(certify.as_bytes()),
        Signature::from_tpm_bytes(&csr.sgn_certify_info_signature).unwrap(),
    )
    .unwrap();

    ctx.verify_signature(
        idevid.object_handle,
        sha256(TcgCsrIdevId::signed_content(&wire).unwrap()),
        ecdsa_from_der(&csr.signature),
    )
    .unwrap();
}

#[test]
fn iak_only_csr_is_signed_by_the_restricted_iak() {
    let swtpm = SwtpmInstance::start();
    let mut ctx = Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).unwrap());
    ctx.startup(StartupType::Clear).unwrap();
    let iak = ctx
        .create_primary(
            Hierarchy::Endorsement,
            PrimaryTemplate::IakEccNistP256.to_public().unwrap(),
            CreateOptions::default(),
        )
        .unwrap();
    let request = TcgCsrIdevIdRequest {
        hash_alg: HashingAlgorithm::Sha256,
        prod_model: b"model-a".to_vec(),
        prod_serial: b"sn-1".to_vec(),
        prod_ca_data: Vec::new(),
        boot_event_log: Vec::new(),
        ek_cert: vec![0x30, 0x00],
        iak: iak.object_handle,
        idevid: None,
        iak_creation: None,
    };
    let csr = create_tcg_csr_idevid(&mut ctx, &request).unwrap();
    let wire = csr.to_bytes().unwrap();
    ctx.verify_signature(
        iak.object_handle,
        sha256(TcgCsrIdevId::signed_content(&wire).unwrap()),
        ecdsa_from_der(&csr.signature),
    )
    .unwrap();
}
