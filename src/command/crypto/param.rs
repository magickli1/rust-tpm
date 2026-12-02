//! Parameter encryption for the first TPM2B in a command or response (Part 1 §21).
//!
//! The size field stays in the clear. CFB uses `KDFa(..., "CFB", nonceNewer, nonceOlder)`.
//! XOR uses the session hash, matching the reference TPM, not the XOR definition's hash.

use zeroize::Zeroizing;

use crate::command::error::{Error, Result};
use crate::command::structures::SymmetricDefinition;
use crate::command::tpmi::{HashingAlgorithm, SymmetricMode};

use super::aes;
use super::kdf;

pub(crate) fn crypt_first_parameter(
    symmetric: SymmetricDefinition,
    auth_hash: HashingAlgorithm,
    session_value: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    parameter: &mut [u8],
    decrypt: bool,
) -> Result<()> {
    if parameter.len() < 2 {
        return Err(Error::invalid("parameter buffer is not a sized TPM2B"));
    }
    let n = u16::from_be_bytes([parameter[0], parameter[1]]) as usize;
    if parameter.len() < 2 + n {
        return Err(Error::invalid("parameter buffer is not a sized TPM2B"));
    }
    let data = &mut parameter[2..2 + n];
    if data.is_empty() {
        return Ok(());
    }
    match symmetric {
        SymmetricDefinition::Xor(_) => {
            xor_obfuscate(auth_hash, session_value, nonce_newer, nonce_older, data)
        }
        SymmetricDefinition::Aes { key_bits, mode } => {
            if mode != SymmetricMode::Cfb {
                return Err(Error::invalid("parameter encryption requires CFB"));
            }
            aes_cfb(
                auth_hash,
                session_value,
                nonce_newer,
                nonce_older,
                key_bits,
                data,
                decrypt,
            )
        }
        SymmetricDefinition::Null => Err(Error::invalid(
            "session symmetric algorithm is TPM_ALG_NULL",
        )),
        SymmetricDefinition::Sm4 { .. } | SymmetricDefinition::Camellia { .. } => Err(
            Error::invalid("symmetric algorithm not supported for parameter encryption"),
        ),
    }
}

fn xor_obfuscate(
    hash: HashingAlgorithm,
    session_value: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    data: &mut [u8],
) -> Result<()> {
    let bits = u32::try_from(data.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(Error::invalid("parameter buffer is too large to encrypt"))?;
    let mask = kdf::kdfa(hash, session_value, b"XOR", nonce_newer, nonce_older, bits)?;
    for (b, m) in data.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
    Ok(())
}

fn aes_cfb(
    hash: HashingAlgorithm,
    session_value: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    key_bits: u16,
    data: &mut [u8],
    decrypt: bool,
) -> Result<()> {
    if key_bits != 128 && key_bits != 256 {
        return Err(Error::invalid(
            "parameter encryption supports AES-128 and AES-256",
        ));
    }
    let bits = u32::from(key_bits) + 128;
    let key_iv: Zeroizing<Vec<u8>> =
        kdf::kdfa(hash, session_value, b"CFB", nonce_newer, nonce_older, bits)?;
    let key_len = usize::from(key_bits / 8);
    if key_iv.len() < key_len + 16 {
        return Err(Error::invalid(
            "parameter encryption supports AES-128 and AES-256",
        ));
    }
    let key = &key_iv[..key_len];
    let iv = &key_iv[key_len..key_len + 16];
    if decrypt {
        aes::cfb_decrypt(key, iv, data)
    } else {
        aes::cfb_encrypt(key, iv, data)
    }
}

pub(crate) fn symmetric_can_encrypt(symmetric: SymmetricDefinition) -> Result<()> {
    match symmetric {
        SymmetricDefinition::Null => Err(Error::invalid(
            "session symmetric algorithm is TPM_ALG_NULL",
        )),
        SymmetricDefinition::Xor(_) => Ok(()),
        SymmetricDefinition::Aes { key_bits, mode } => {
            if mode != SymmetricMode::Cfb {
                return Err(Error::invalid("parameter encryption requires CFB"));
            }
            if key_bits != 128 && key_bits != 256 {
                return Err(Error::invalid(
                    "parameter encryption supports AES-128 and AES-256",
                ));
            }
            Ok(())
        }
        SymmetricDefinition::Sm4 { .. } | SymmetricDefinition::Camellia { .. } => Err(
            Error::invalid("symmetric algorithm not supported for parameter encryption"),
        ),
    }
}
