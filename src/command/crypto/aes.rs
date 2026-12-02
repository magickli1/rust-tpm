//! AES-CFB parameter encryption and AES-CMAC session authentication.

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use aes::{Aes128, Aes256};
use cmac::{Cmac, Mac};

use crate::command::error::{Error, Result};

pub(crate) fn cfb_encrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    match key.len() {
        16 => cfb_mode::Encryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| Error::invalid("invalid AES-CFB IV length"))?
            .encrypt(data),
        32 => cfb_mode::Encryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| Error::invalid("invalid AES-CFB IV length"))?
            .encrypt(data),
        _ => return Err(Error::invalid("AES key must be 128 or 256 bits")),
    }
    Ok(())
}

pub(crate) fn cfb_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
    match key.len() {
        16 => cfb_mode::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| Error::invalid("invalid AES-CFB IV length"))?
            .decrypt(data),
        32 => cfb_mode::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| Error::invalid("invalid AES-CFB IV length"))?
            .decrypt(data),
        _ => return Err(Error::invalid("AES key must be 128 or 256 bits")),
    }
    Ok(())
}

pub(crate) fn cmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    match key.len() {
        16 => compute_cmac(Cmac::<Aes128>::new_from_slice(key), data),
        32 => compute_cmac(Cmac::<Aes256>::new_from_slice(key), data),
        _ => Err(Error::invalid("AES key must be 128 or 256 bits")),
    }
}

fn compute_cmac<M: Mac>(
    mac: std::result::Result<M, cmac::digest::InvalidLength>,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut mac = mac.map_err(|_| Error::invalid("invalid AES-CMAC key length"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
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
    fn cfb_partial_block_roundtrip() {
        let key: Vec<u8> = (0..16).collect();
        let iv: Vec<u8> = (16..32).collect();
        let pt = b"hello tpm parameter!!".to_vec();
        let mut buf = pt.clone();
        cfb_encrypt(&key, &iv, &mut buf).unwrap();
        assert_eq!(buf, hex("6f9b83188ef5771efd2e9e70fcf5fff60d58d5f7f2"));
        cfb_decrypt(&key, &iv, &mut buf).unwrap();
        assert_eq!(buf, pt);
        assert!(cfb_encrypt(&key, &[0; 15], &mut buf).is_err());
    }

    #[test]
    fn cmac_sp800_38b() {
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(
            cmac(&key, &[]).unwrap(),
            hex("bb1d6929e95937287fa37d129b756746")
        );
        assert_eq!(
            cmac(&key, &hex("6bc1bee22e409f96e93d7e117393172a")).unwrap(),
            hex("070a16b46b4d4144f79bdd9dd04a287c")
        );
        assert_eq!(
            cmac(
                &key,
                &hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
            )
            .unwrap(),
            hex("ce0cbf1738f4df6428b1d93bf12081c9")
        );
    }
}
