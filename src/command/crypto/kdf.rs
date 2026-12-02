//! Hash, HMAC, and KDFa (Part 1 §11.4.10.2) over the `sha2` digests.

use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::command::error::{Error, Result};
use crate::command::tpmi::HashingAlgorithm;

fn unsupported() -> Error {
    Error::invalid("hash algorithm not supported by rust-tpm (SHA-256/384/512 only)")
}

fn block_size(alg: HashingAlgorithm) -> Result<usize> {
    match alg {
        HashingAlgorithm::Sha256 => Ok(64),
        HashingAlgorithm::Sha384 | HashingAlgorithm::Sha512 => Ok(128),
        _ => Err(unsupported()),
    }
}

/// `H(parts[0] ‖ parts[1] ‖ …)`.
pub(crate) fn digest(alg: HashingAlgorithm, parts: &[&[u8]]) -> Result<Vec<u8>> {
    fn run<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    match alg {
        HashingAlgorithm::Sha256 => Ok(run::<Sha256>(parts)),
        HashingAlgorithm::Sha384 => Ok(run::<Sha384>(parts)),
        HashingAlgorithm::Sha512 => Ok(run::<Sha512>(parts)),
        _ => Err(unsupported()),
    }
}

/// RFC 2104 HMAC.
pub(crate) fn hmac(alg: HashingAlgorithm, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let bs = block_size(alg)?;
    let mut k = Zeroizing::new(if key.len() > bs {
        digest(alg, &[key])?
    } else {
        key.to_vec()
    });
    k.resize(bs, 0);
    let ipad: Zeroizing<Vec<u8>> = Zeroizing::new(k.iter().map(|b| b ^ 0x36).collect());
    let opad: Zeroizing<Vec<u8>> = Zeroizing::new(k.iter().map(|b| b ^ 0x5c).collect());
    let mut inner_parts: Vec<&[u8]> = vec![&ipad];
    inner_parts.extend_from_slice(parts);
    let inner = digest(alg, &inner_parts)?;
    digest(alg, &[&opad, &inner])
}

/// KDFa(hashAlg, key, label, contextU, contextV, bits) — counter mode, SP800-108.
pub(crate) fn kdfa(
    alg: HashingAlgorithm,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = bits.div_ceil(8) as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes + 64));
    let mut counter: u32 = 0;
    while out.len() < bytes {
        counter += 1;
        let block = hmac(
            alg,
            key,
            &[
                &counter.to_be_bytes(),
                label,
                &[0],
                context_u,
                context_v,
                &bits.to_be_bytes(),
            ],
        )?;
        out.extend_from_slice(&block);
    }
    out.truncate(bytes);
    Ok(out)
}

/// Constant-time byte comparison.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// KDFe (Part 1): `H(counter || Z || label || partyU || partyV)`.
///
/// `label` is used as given. Session salt passes `SECRET` with its terminating NUL
/// already included, and KDFe does not add another separator.
pub(crate) fn kdfe(
    alg: HashingAlgorithm,
    z: &[u8],
    label: &[u8],
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = bits.div_ceil(8) as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes + 64));
    let mut counter = 0u32;
    while out.len() < bytes {
        counter += 1;
        let block = digest(alg, &[&counter.to_be_bytes(), z, label, party_u, party_v])?;
        out.extend_from_slice(&block);
    }
    out.truncate(bytes);
    Ok(out)
}

/// HMAC when `alg` is a TPM hash; AES-CMAC when it is `TPM_ALG_CMAC` or `TPM_ALG_AES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    /// HMAC over a TPM hash algorithm.
    Hmac(HashingAlgorithm),
    /// AES-CMAC. The key length selects AES-128 or AES-256.
    Cmac,
}

impl MacAlgorithm {
    /// A TPM hash algorithm selects HMAC. `TPM_ALG_CMAC` (`0x003F`) and `TPM_ALG_AES` select CMAC.
    ///
    /// # Errors
    ///
    /// Returns an error when `alg` is neither a hash nor AES-CMAC.
    pub fn from_algorithm_id(alg: u16) -> Result<Self> {
        const TPM_ALG_CMAC: u16 = 0x003F;
        if alg == TPM_ALG_CMAC || alg == crate::command::constants::TPM_ALG_AES {
            return Ok(Self::Cmac);
        }
        match HashingAlgorithm::try_from(alg) {
            Ok(HashingAlgorithm::Null | HashingAlgorithm::Unknown(_)) => Err(Error::invalid(
                "MAC algorithm is not a TPM hash or AES-CMAC",
            )),
            Ok(hash) => Ok(Self::Hmac(hash)),
            Err(e) => Err(e.into()),
        }
    }
}

/// HMAC or AES-CMAC over `parts` concatenated.
pub(crate) fn mac(alg: MacAlgorithm, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    match alg {
        MacAlgorithm::Hmac(hash) => hmac(hash, key, parts),
        MacAlgorithm::Cmac => {
            let mut data = Vec::new();
            for part in parts {
                data.extend_from_slice(part);
            }
            super::aes::cmac(key, &data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let key = b"Jefe";
        let msg = b"what do ya want for nothing?";
        assert_eq!(
            hmac(HashingAlgorithm::Sha256, key, &[msg]).unwrap(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            hmac(HashingAlgorithm::Sha384, key, &[&msg[..4], &msg[4..]]).unwrap(),
            hex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")
        );
        assert_eq!(
            hmac(HashingAlgorithm::Sha512, key, &[msg]).unwrap()[..8],
            hex("164b7a7bfcf819e2")[..]
        );
    }

    #[test]
    fn hmac_long_key_is_hashed() {
        let key = [0xaau8; 131];
        let msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hmac(HashingAlgorithm::Sha256, &key, &[msg]).unwrap(),
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    #[test]
    fn kdfa_lengths_and_determinism() {
        let a = kdfa(HashingAlgorithm::Sha256, b"k", b"ATH", b"u", b"v", 256).unwrap();
        let b = kdfa(HashingAlgorithm::Sha256, b"k", b"ATH", b"u", b"v", 256).unwrap();
        assert_eq!(*a, *b);
        assert_eq!(a.len(), 32);
        let long = kdfa(HashingAlgorithm::Sha256, b"k", b"ATH", b"u", b"v", 520).unwrap();
        assert_eq!(long.len(), 65);
        assert_ne!(long[..32], a[..]);
    }

    #[test]
    fn unsupported_and_ct_eq() {
        assert!(digest(HashingAlgorithm::Sha1, &[b"x"]).is_err());
        assert!(hmac(HashingAlgorithm::Null, b"k", &[]).is_err());
        assert!(ct_eq(b"ab", b"ab"));
        assert!(!ct_eq(b"ab", b"ac"));
        assert!(!ct_eq(b"ab", b"a"));
    }
}
