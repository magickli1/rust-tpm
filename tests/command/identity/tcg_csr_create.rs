//! TPM-backed TCG-CSR-IDEVID creation over a scripted TPM (v1.10r9 §6.1, §6.2).

use rust_tpm::abstraction::identity::{
    create_tcg_csr_idevid, tpm_signature_to_der, IakCreation, TcgCsrIdevId, TcgCsrIdevIdRequest,
};
use rust_tpm::mock::{
    self,
    wire::{bytes, response, with_script, Exchange},
};
use rust_tpm::{
    CreationTicket, Digest, HashingAlgorithm, KeyHandle, Marshal, PrimaryTemplate, Public,
    Signature, Unmarshal,
};
use sha2::Sha256;

const IAK: &str = "81 02 00 01";
const IDEVID: &str = "81 02 00 00";
const SEQUENCE: &str = "80 00 00 05";
const ENDORSEMENT: &str = "40 00 00 0b";
const TICKET: &str = "80 24 40 00 00 0b 00 04 de ad be ef";

fn sized(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

fn attest(tag: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = bytes("ff 54 43 47");
    out.extend(tag.to_be_bytes());
    out.extend(bytes("00 04 40 00 00 07 00 00"));
    out.extend([0; 25]);
    out.extend_from_slice(payload);
    out
}

fn attest_reply(attest: &[u8], signature: &Signature, passwords: usize) -> Vec<u8> {
    let mut params = sized(attest);
    params.extend(signature.to_tpm_bytes());
    response(&params, passwords)
}

fn public(template: PrimaryTemplate) -> Public {
    template.to_public().unwrap()
}

fn read_public(handle: &str, public: &Public) -> Exchange {
    Exchange::new(0x173, handle, 0, "", mock::read_public(public).unwrap())
}

fn request(idevid: Option<KeyHandle>, iak_creation: Option<IakCreation>) -> TcgCsrIdevIdRequest {
    TcgCsrIdevIdRequest {
        hash_alg: HashingAlgorithm::Sha256,
        prod_model: b"model-a".to_vec(),
        prod_serial: b"sn-1".to_vec(),
        prod_ca_data: Vec::new(),
        boot_event_log: b"log".to_vec(),
        ek_cert: vec![0x30, 0x00],
        iak: KeyHandle::from_tpm(0x8102_0001),
        idevid,
        iak_creation,
    }
}

fn unsigned_csr(request: &TcgCsrIdevIdRequest, iak: &Public) -> TcgCsrIdevId {
    TcgCsrIdevId {
        hash_alg: request.hash_alg.id(),
        hash_sz: request.hash_alg.digest_size() as u32,
        prod_model: request.prod_model.clone(),
        prod_serial: request.prod_serial.clone(),
        prod_ca_data: request.prod_ca_data.clone(),
        boot_event_log: request.boot_event_log.clone(),
        ek_cert: request.ek_cert.clone(),
        attest_pub: iak.to_tpm_bytes(),
        at_create_ticket: Vec::new(),
        at_certify_info: Vec::new(),
        at_certify_info_signature: Vec::new(),
        signing_pub: Vec::new(),
        sgn_certify_info: Vec::new(),
        sgn_certify_info_signature: Vec::new(),
        pad: Vec::new(),
        signature: Vec::new(),
    }
}

/// Hash-sequence and sign exchanges for `content`, chunked at 1024 bytes.
fn hash_and_sign(
    content: &[u8],
    hash_alg: &str,
    signer: &str,
    signature: &Signature,
) -> Vec<Exchange> {
    let digest = <Sha256 as sha2::Digest>::digest(content).to_vec();
    let mut steps = vec![Exchange::new(
        0x186,
        "",
        0,
        &format!("00 00 {hash_alg}"),
        response(&bytes(SEQUENCE), 0),
    )];
    let last = (content.len() - 1) / 1024 * 1024;
    for chunk in content[..last].chunks(1024) {
        let mut update = Exchange::new(0x15c, SEQUENCE, 1, "", response(&[], 1));
        update.parameters = sized(chunk);
        steps.push(update);
    }
    let mut result = sized(&digest);
    result.extend(bytes(TICKET));
    let mut complete = Exchange::new(0x13e, SEQUENCE, 1, "", response(&result, 1));
    complete.parameters = sized(&content[last..]);
    complete.parameters.extend(bytes(ENDORSEMENT));
    steps.push(complete);

    let mut sign = Exchange::new(
        0x15d,
        signer,
        1,
        "",
        mock::signature_sessions(signature).unwrap(),
    );
    sign.parameters = sized(&digest);
    sign.parameters.extend(bytes("00 10"));
    sign.parameters.extend(bytes(TICKET));
    steps.push(sign);
    steps
}

fn content_of(csr: &TcgCsrIdevId) -> Vec<u8> {
    let wire = csr.to_bytes().unwrap();
    TcgCsrIdevId::signed_content(&wire).unwrap().to_vec()
}

#[test]
fn iak_and_idevid_single_pass_certifies_both_and_signs_with_idevid() {
    let iak = public(PrimaryTemplate::IakEccNistP256);
    let idevid = public(PrimaryTemplate::IdevidEccNistP256);
    let signature = mock::ecdsa_sha256_signature();
    let creation_hash = Digest::try_from(vec![0xc1; 32]).unwrap();
    let ticket_bytes = bytes("80 21 40 00 00 0b 00 00");
    let creation = IakCreation {
        creation_hash: creation_hash.clone(),
        creation_ticket: CreationTicket::from_tpm_bytes(&ticket_bytes).unwrap(),
    };
    let request = request(Some(KeyHandle::from_tpm(0x8102_0000)), Some(creation));

    let mut creation_payload = bytes("00 01 aa");
    creation_payload.extend(sized(creation_hash.as_bytes()));
    let creation_attest = attest(0x801a, &creation_payload);
    let certify_attest = attest(0x8017, &bytes("00 01 bb 00 01 cc"));

    let mut expected = unsigned_csr(&request, &iak);
    expected.at_create_ticket = ticket_bytes.clone();
    expected.at_certify_info = sized(&creation_attest);
    expected.at_certify_info_signature = signature.to_tpm_bytes();
    expected.signing_pub = idevid.to_tpm_bytes();
    expected.sgn_certify_info = sized(&certify_attest);
    expected.sgn_certify_info_signature = signature.to_tpm_bytes();
    expected.zero_pad();

    let mut certify_creation = Exchange::new(
        0x14a,
        &format!("{IAK} {IAK}"),
        1,
        "00 00",
        attest_reply(&creation_attest, &signature, 1),
    );
    certify_creation
        .parameters
        .extend(sized(creation_hash.as_bytes()));
    certify_creation.parameters.extend(bytes("00 10"));
    certify_creation.parameters.extend(&ticket_bytes);

    let mut steps = vec![
        read_public(IAK, &iak),
        certify_creation,
        read_public(IDEVID, &idevid),
        Exchange::new(
            0x148,
            &format!("{IDEVID} {IAK}"),
            2,
            "00 00 00 10",
            attest_reply(&certify_attest, &signature, 2),
        ),
    ];
    steps.extend(hash_and_sign(
        &content_of(&expected),
        "00 0b",
        IDEVID,
        &signature,
    ));

    let csr = with_script(steps, |ctx| create_tcg_csr_idevid(ctx, &request).unwrap());
    expected.signature = tpm_signature_to_der(&signature).unwrap();
    assert_eq!(csr, expected);
    let wire = csr.to_bytes().unwrap();
    assert_eq!(TcgCsrIdevId::from_bytes(&wire).unwrap(), expected);
}

#[test]
fn iak_only_csr_hashes_large_content_in_chunks_and_signs_with_iak() {
    let iak = public(PrimaryTemplate::IakEccNistP256);
    let signature = mock::ecdsa_sha256_signature();
    let mut request = request(None, None);
    request.boot_event_log = vec![0x5a; 2100];

    let mut expected = unsigned_csr(&request, &iak);
    expected.zero_pad();
    let content = content_of(&expected);
    assert!(content.len() > 2048);

    let mut steps = vec![read_public(IAK, &iak)];
    steps.extend(hash_and_sign(&content, "00 0b", IAK, &signature));

    let csr = with_script(steps, |ctx| create_tcg_csr_idevid(ctx, &request).unwrap());
    expected.signature = tpm_signature_to_der(&signature).unwrap();
    assert_eq!(csr, expected);
    assert!(csr.signing_pub.is_empty() && csr.at_certify_info.is_empty());
}

#[test]
fn signature_hash_that_differs_from_hash_alg_is_rejected() {
    let iak = public(PrimaryTemplate::IakEccNistP256);
    let mut request = request(None, None);
    request.hash_alg = HashingAlgorithm::Sha384;
    let mut expected = unsigned_csr(&request, &iak);
    expected.zero_pad();

    let mut steps = vec![read_public(IAK, &iak)];
    steps.extend(hash_and_sign(
        &content_of(&expected),
        "00 0c",
        IAK,
        &mock::ecdsa_sha256_signature(),
    ));
    let err = with_script(steps, |ctx| {
        create_tcg_csr_idevid(ctx, &request).unwrap_err()
    });
    assert!(err.to_string().contains("hashAlgoId"), "{err}");
}
