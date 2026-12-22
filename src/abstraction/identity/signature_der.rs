//! DER form of a TPM signature for the TCG-CSR `signature` field (v1.10r9 §13.1).

use crate::command::constants::TPM_ALG_ECDSA;
use crate::command::error::{Error, Result};
use crate::types::{HashingAlgorithm, Signature};

const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// Encode a `TPMT_SIGNATURE` as DER `SEQUENCE { AlgorithmIdentifier, BIT STRING }`.
///
/// §13.1 asks for a DER signature that carries its algorithm identifier. The
/// two members are the X.509 `signatureAlgorithm` and `signatureValue`
/// (RFC 5280 §4.1.1.2–3): ECDSA uses `ecdsa-with-SHA*` with an
/// `Ecdsa-Sig-Value` inside the BIT STRING (RFC 5758), RSASSA-PKCS1-v1_5 uses
/// `sha*WithRSAEncryption` with NULL parameters and the raw signature.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] for schemes other than ECDSA and RSASSA,
/// for hashes other than SHA-256/384/512, and for empty signature values.
pub fn tpm_signature_to_der(signature: &Signature) -> Result<Vec<u8>> {
    let (algorithm, value) = match signature {
        Signature::Ecc { scheme, hash, r, s } if *scheme == TPM_ALG_ECDSA => {
            let oid = match hash {
                HashingAlgorithm::Sha256 => OID_ECDSA_WITH_SHA256,
                HashingAlgorithm::Sha384 => OID_ECDSA_WITH_SHA384,
                HashingAlgorithm::Sha512 => OID_ECDSA_WITH_SHA512,
                _ => return Err(Error::invalid("unsupported signature hash for DER")),
            };
            let mut ints = integer(r.as_bytes())?;
            ints.extend(integer(s.as_bytes())?);
            (
                tlv(TAG_SEQUENCE, &tlv(TAG_OID, oid)),
                tlv(TAG_SEQUENCE, &ints),
            )
        }
        Signature::RsaSsa { hash, sig } => {
            let oid = match hash {
                HashingAlgorithm::Sha256 => OID_SHA256_WITH_RSA,
                HashingAlgorithm::Sha384 => OID_SHA384_WITH_RSA,
                HashingAlgorithm::Sha512 => OID_SHA512_WITH_RSA,
                _ => return Err(Error::invalid("unsupported signature hash for DER")),
            };
            if sig.as_bytes().is_empty() {
                return Err(Error::invalid("empty RSA signature"));
            }
            let mut alg = tlv(TAG_OID, oid);
            alg.extend(tlv(TAG_NULL, &[]));
            (tlv(TAG_SEQUENCE, &alg), sig.as_bytes().to_vec())
        }
        _ => return Err(Error::invalid("unsupported signature scheme for DER")),
    };
    let mut bits = vec![0u8];
    bits.extend(value);
    let mut body = algorithm;
    body.extend(tlv(TAG_BIT_STRING, &bits));
    Ok(tlv(TAG_SEQUENCE, &body))
}

/// Unsigned big-endian bytes as a minimal DER INTEGER.
fn integer(unsigned: &[u8]) -> Result<Vec<u8>> {
    let first = unsigned.iter().position(|b| *b != 0);
    let Some(first) = first else {
        return Err(Error::invalid("zero ECDSA signature component"));
    };
    let trimmed = &unsigned[first..];
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    Ok(tlv(TAG_INTEGER, &content))
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}
