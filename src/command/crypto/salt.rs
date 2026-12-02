//! Salt for `TPM2_StartAuthSession` (Part 1 §19.6).
//!
//! RSA always uses OAEP. The hash and the salt length come from the key's
//! nameAlg; the key scheme is not consulted, so a null scheme and a non-null
//! scheme encrypt the same way. The label is `SECRET` including the terminating
//! NUL that `TPM2B_STRING` counts. ECC uses ephemeral P-256 ECDH and KDFe with
//! the same label. The salt itself is the KDFa input, not stored on the session.

use getrandom::SysRng;
use rsa::rand_core::TryCryptoRng;
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::{BoxedUint, Generate, Oaep, PublicKey as RsaPublicKey};
use zeroize::Zeroizing;

use crate::command::error::{Error, Result};
use crate::command::structures::{
    EccParameter, EccPoint, EncryptedSecret, Public, PublicParameters,
};
use crate::command::tpmi::{EccCurve, HashingAlgorithm};
use crate::types::marshal::Encode;
use crate::types::PublicUnique;

use super::kdf;
use super::p256;

/// Label passed to OAEP and KDFe. The size includes the NUL.
const SECRET_LABEL: &[u8] = b"SECRET\0";

pub(crate) struct SessionSalt {
    pub encrypted: EncryptedSecret,
    pub salt: Zeroizing<Vec<u8>>,
}

pub(crate) fn encrypt_session_salt(public: &Public) -> Result<SessionSalt> {
    match public.parameters() {
        PublicParameters::Rsa { exponent, .. } => encrypt_rsa(public, *exponent),
        PublicParameters::Ecc { curve, .. } => encrypt_ecc(public, *curve),
        _ => Err(Error::invalid("tpmKey must be an RSA or ECC decrypt key")),
    }
}

fn encrypt_rsa(public: &Public, exponent: u32) -> Result<SessionSalt> {
    let hash = salt_hash(public.name_alg())?;
    let salt = random_bytes(hash.digest_size())?;
    let modulus = match public.unique() {
        PublicUnique::Rsa(n) => n.as_bytes(),
        _ => return Err(Error::invalid("tpmKey must be an RSA or ECC decrypt key")),
    };
    let e = if exponent == 0 { 65537 } else { exponent };
    let encrypted = rsa_oaep(&mut SysRng, modulus, e, &salt, hash)?;
    Ok(SessionSalt {
        encrypted: EncryptedSecret::try_from(encrypted)?,
        salt,
    })
}

/// OAEP hash for a salted session. Always `nameAlg`, never the key scheme.
fn salt_hash(name_alg: HashingAlgorithm) -> Result<HashingAlgorithm> {
    if name_alg.digest_size() == 0 || kdf::digest(name_alg, &[]).is_err() {
        return Err(Error::invalid(
            "tpmKey hash algorithm is not supported for session salt",
        ));
    }
    Ok(name_alg)
}

fn encrypt_ecc(public: &Public, curve: EccCurve) -> Result<SessionSalt> {
    if curve != EccCurve::NistP256 {
        return Err(Error::invalid(
            "ECC salted sessions support NIST P-256 only",
        ));
    }
    let hash = public.name_alg();
    if kdf::digest(hash, &[]).is_err() {
        return Err(Error::invalid(
            "tpmKey hash algorithm is not supported for session salt",
        ));
    }
    let (px, py) = match public.unique() {
        PublicUnique::Ecc(point) => (point.x.as_bytes(), point.y.as_bytes()),
        _ => return Err(Error::invalid("tpmKey must be an RSA or ECC decrypt key")),
    };
    let secret = ::p256::SecretKey::try_generate_from_rng(&mut SysRng)
        .map_err(|_| Error::invalid("system RNG unavailable"))?;
    let shared = p256::ecdh_p256(&secret, px, py).map_err(Error::invalid)?;
    let salt = kdf::kdfe(
        hash,
        shared.zx.as_ref(),
        SECRET_LABEL,
        &shared.qx,
        px,
        (hash.digest_size() * 8) as u32,
    )?;
    let mut point = Vec::new();
    EccPoint {
        x: EccParameter::try_from(shared.qx.to_vec())?,
        y: EccParameter::try_from(shared.qy.to_vec())?,
    }
    .encode(&mut point);
    Ok(SessionSalt {
        encrypted: EncryptedSecret::try_from(point)?,
        salt,
    })
}

fn rsa_oaep(
    rng: &mut impl TryCryptoRng,
    modulus: &[u8],
    exponent: u32,
    message: &[u8],
    hash: HashingAlgorithm,
) -> Result<Vec<u8>> {
    let modulus = BoxedUint::from_be_slice_vartime(modulus);
    let key = RsaPublicKey::new(modulus, BoxedUint::from(exponent))
        .map_err(|_| Error::invalid("invalid session salt RSA public key"))?;
    match hash {
        HashingAlgorithm::Sha256 => {
            key.encrypt(rng, Oaep::<Sha256>::new_with_label(SECRET_LABEL), message)
        }
        HashingAlgorithm::Sha384 => {
            key.encrypt(rng, Oaep::<Sha384>::new_with_label(SECRET_LABEL), message)
        }
        HashingAlgorithm::Sha512 => {
            key.encrypt(rng, Oaep::<Sha512>::new_with_label(SECRET_LABEL), message)
        }
        _ => return Err(Error::invalid("unsupported session salt hash")),
    }
    .map_err(|_| Error::invalid("RSA-OAEP session salt encryption failed"))
}

fn random_bytes(n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).map_err(|_| Error::invalid("system RNG unavailable"))?;
    Ok(Zeroizing::new(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::rand_core::{TryCryptoRng, TryRng};

    struct OaepVectorRng;

    impl TryRng for OaepVectorRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
            Ok(0x1111_1111)
        }

        fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
            Ok(0x1111_1111_1111_1111)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
            dst.fill(0x11);
            Ok(())
        }
    }

    impl TryCryptoRng for OaepVectorRng {}

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn oaep_sha256_secret_label() {
        let n = hex(concat!(
            "ad0f4b5c85aba42c4e191525680388678415a5ecc8edcf91d98576716a9739e1",
            "46e9a167e765b63232252940f4f19f067e8f3c68d9d019ac1f1b8d8d2dce78ad",
            "d4a2f0f1c87e91ec6b528bcca56356751f22d08d338f653fcd980b67264f7b75",
            "8332f7be995fbafa7e70ba1fe35d166062859f40cfeadb77e72dbe6b0c0e3975",
            "fea43507"
        ));
        let msg: Vec<u8> = (0..32).collect();
        let ct = rsa_oaep(
            &mut OaepVectorRng,
            &n,
            65537,
            &msg,
            HashingAlgorithm::Sha256,
        )
        .unwrap();
        assert_eq!(
            ct,
            hex(concat!(
                "6fd19bfa8d010b5cb8b38aeb3e546d73fa19de7c09701970e391977de6da36b4",
                "1f37f581f2e9b990885a0c48269df598c07884dff78f9fb925534f70d008d60d",
                "cb44e0d3bd5634cd46aaded4dd9766adaa3dd788ae3b9ea7766ce4081a6d139f",
                "60ca6ad9d6a0d0ae754a05026465d996527278ac3c342f96cb9ce385eb5124d1",
                "53e03b1c"
            ))
        );
    }

    #[test]
    fn rsa_salt_length_follows_name_alg_not_scheme() {
        use crate::command::structures::{
            AsymmetricScheme, PublicBuilder, PublicKeyRsa, SymmetricDefinition,
        };
        use crate::types::PublicUnique;

        let n = hex(concat!(
            "ad0f4b5c85aba42c4e191525680388678415a5ecc8edcf91d98576716a9739e1",
            "46e9a167e765b63232252940f4f19f067e8f3c68d9d019ac1f1b8d8d2dce78ad",
            "d4a2f0f1c87e91ec6b528bcca56356751f22d08d338f653fcd980b67264f7b75",
            "8332f7be995fbafa7e70ba1fe35d166062859f40cfeadb77e72dbe6b0c0e3975",
            "fea43507"
        ));
        let public = |scheme| {
            PublicBuilder::new(PublicParameters::Rsa {
                symmetric: SymmetricDefinition::Null,
                scheme,
                key_bits: (n.len() * 8) as u16,
                exponent: 0,
            })
            .with_name_alg(HashingAlgorithm::Sha256)
            .with_unique(PublicUnique::Rsa(
                PublicKeyRsa::try_from(n.clone()).unwrap(),
            ))
            .build()
            .unwrap()
        };
        for scheme in [
            AsymmetricScheme::Null,
            AsymmetricScheme::Oaep(HashingAlgorithm::Sha384),
            AsymmetricScheme::RsaEs,
        ] {
            let salt = encrypt_session_salt(&public(scheme)).unwrap();
            assert_eq!(
                salt.salt.len(),
                HashingAlgorithm::Sha256.digest_size(),
                "{scheme:?}"
            );
            assert_eq!(salt.encrypted.as_bytes().len(), n.len(), "{scheme:?}");
        }
    }

    #[test]
    fn kdfe_p256_salt() {
        let d = hex(concat!(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef"
        ));
        let px = hex(concat!(
            "5f697b6fa1e70a2ebba3788c38c5256b",
            "1602e2197c55b6a44601b3fc66a57ea9"
        ));
        let py = hex(concat!(
            "65a92f96a8651d1f59cc5a7db253b64e",
            "f5b36bbeaa9015008c43e88bc4b94dec"
        ));
        let shared =
            p256::ecdh_p256(&::p256::SecretKey::from_slice(&d).unwrap(), &px, &py).unwrap();
        let salt = kdf::kdfe(
            HashingAlgorithm::Sha256,
            shared.zx.as_ref(),
            SECRET_LABEL,
            &shared.qx,
            &px,
            256,
        )
        .unwrap();
        assert_eq!(
            *salt,
            hex(concat!(
                "3b5f9d521be0c706121ebf14910aa272",
                "01b5a8d59a71b1f1b5b31cc05ba14bf3"
            ))
        );
    }
}
