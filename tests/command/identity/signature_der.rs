//! DER encoding of TPM signatures for the TCG-CSR `signature` field.

use rust_tpm::abstraction::identity::tpm_signature_to_der;
use rust_tpm::mock::{self, wire::bytes};
use rust_tpm::types::{EccParameter, PublicKeyRsa};
use rust_tpm::{HashingAlgorithm, Signature};

const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECSCHNORR: u16 = 0x001C;

fn ecdsa(hash: HashingAlgorithm, r: Vec<u8>, s: Vec<u8>) -> Signature {
    Signature::Ecc {
        scheme: TPM_ALG_ECDSA,
        hash,
        r: EccParameter::try_from(r).unwrap(),
        s: EccParameter::try_from(s).unwrap(),
    }
}

#[test]
fn ecdsa_sha256_wraps_algorithm_identifier_and_sig_value() {
    let der = tpm_signature_to_der(&mock::ecdsa_sha256_signature()).unwrap();
    let mut expected = bytes("30 55 30 0a 06 08 2a 86 48 ce 3d 04 03 02 03 47 00 30 44 02 20");
    expected.extend([1; 32]);
    expected.extend(bytes("02 20"));
    expected.extend([2; 32]);
    assert_eq!(der, expected);
}

#[test]
fn ecdsa_integers_are_minimal_and_non_negative() {
    let mut r = vec![0; 31];
    r.push(0x05);
    let der = tpm_signature_to_der(&ecdsa(HashingAlgorithm::Sha384, r, vec![0x80])).unwrap();
    assert_eq!(
        der,
        bytes("30 18 30 0a 06 08 2a 86 48 ce 3d 04 03 03 03 0a 00 30 07 02 01 05 02 02 00 80")
    );
}

#[test]
fn rsassa_uses_null_parameters_and_long_form_lengths() {
    let sig = Signature::RsaSsa {
        hash: HashingAlgorithm::Sha512,
        sig: PublicKeyRsa::try_from(vec![0xab; 256]).unwrap(),
    };
    let der = tpm_signature_to_der(&sig).unwrap();
    let prefix = bytes("30 82 01 14 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0d 05 00 03 82 01 01 00");
    assert_eq!(&der[..prefix.len()], prefix.as_slice());
    assert_eq!(der.len(), prefix.len() + 256);
    assert!(der[prefix.len()..].iter().all(|b| *b == 0xab));
}

#[test]
fn unsupported_schemes_hashes_and_zero_values_are_rejected() {
    let schnorr = Signature::Ecc {
        scheme: TPM_ALG_ECSCHNORR,
        hash: HashingAlgorithm::Sha256,
        r: EccParameter::try_from(vec![1]).unwrap(),
        s: EccParameter::try_from(vec![1]).unwrap(),
    };
    let pss = Signature::RsaPss {
        hash: HashingAlgorithm::Sha256,
        sig: PublicKeyRsa::try_from(vec![1]).unwrap(),
    };
    for sig in [
        Signature::Null,
        schnorr,
        pss,
        ecdsa(HashingAlgorithm::Sha1, vec![1], vec![1]),
        ecdsa(HashingAlgorithm::Sha256, vec![0, 0], vec![1]),
        Signature::RsaSsa {
            hash: HashingAlgorithm::Sha256,
            sig: PublicKeyRsa::default(),
        },
    ] {
        assert!(tpm_signature_to_der(&sig).is_err(), "{sig:?}");
    }
}
