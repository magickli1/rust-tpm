//! P-256 ECDH with TPM coordinates represented as unsigned big-endian integers.

use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use zeroize::Zeroizing;

pub(crate) struct EcdhPoint {
    pub qx: [u8; 32],
    pub qy: [u8; 32],
    pub zx: Zeroizing<[u8; 32]>,
}

pub(crate) fn ecdh_p256(
    secret: &SecretKey,
    px: &[u8],
    py: &[u8],
) -> Result<EcdhPoint, &'static str> {
    if px.is_empty() || py.is_empty() || px.len() > 32 || py.len() > 32 {
        return Err("ECC coordinate length is not valid for NIST P-256");
    }
    let mut encoded = [0u8; 65];
    encoded[0] = 4; // SEC 1, uncompressed point.
    encoded[33 - px.len()..33].copy_from_slice(px);
    encoded[65 - py.len()..].copy_from_slice(py);
    let peer = PublicKey::from_sec1_bytes(&encoded).map_err(|_| "invalid TPM NIST P-256 point")?;
    let ephemeral = secret.public_key().to_sec1_point(false);
    let (Some(qx), Some(qy)) = (ephemeral.x(), ephemeral.y()) else {
        return Err("missing ephemeral NIST P-256 coordinates");
    };
    let shared = secret.diffie_hellman(&peer);
    Ok(EcdhPoint {
        qx: (*qx).into(),
        qy: (*qy).into(),
        zx: Zeroizing::new((*shared.raw_secret_bytes()).into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: [u8; 32] = hex_bytes(concat!(
        "ffffffff000000010000000000000000",
        "00000000ffffffffffffffffffffffff"
    ));

    const N_ORDER: [u8; 32] = hex_bytes(concat!(
        "ffffffff00000000ffffffffffffffff",
        "bce6faada7179e84f3b9cac2fc632551"
    ));

    const fn hex_bytes<const N: usize>(s: &str) -> [u8; N] {
        let b = s.as_bytes();
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            out[i] = (hex_val(b[2 * i]) << 4) | hex_val(b[2 * i + 1]);
            i += 1;
        }
        out
    }

    const fn hex_val(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }
    }

    #[test]
    fn generator_times_scalar_matches_known_point() {
        let d = hex_bytes::<32>(concat!(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef"
        ));
        let px = hex_bytes::<32>(concat!(
            "5f697b6fa1e70a2ebba3788c38c5256b",
            "1602e2197c55b6a44601b3fc66a57ea9"
        ));
        let py = hex_bytes::<32>(concat!(
            "65a92f96a8651d1f59cc5a7db253b64e",
            "f5b36bbeaa9015008c43e88bc4b94dec"
        ));
        let got = ecdh_p256(&SecretKey::from_slice(&d).unwrap(), &px, &py).unwrap();
        assert_eq!(
            got.qx,
            hex_bytes::<32>(concat!(
                "d8cd12ea5c67f2f8a00c1124893edcfa",
                "6754c4d6cede6be13bdf2295c810a97f"
            ))
        );
        assert_eq!(
            *got.zx,
            hex_bytes::<32>(concat!(
                "e9405d63ba36658cd5554f2fb2be8816",
                "a9f68b6f275dc098473b559e7e1af566"
            ))
        );
    }

    #[test]
    fn ecdh_rejects_scalar_outside_order() {
        assert!(SecretKey::from_slice(&[0u8; 32]).is_err());
        assert!(SecretKey::from_slice(&N_ORDER).is_err());
    }

    #[test]
    fn ecdh_rejects_point_not_on_curve() {
        let d = hex_bytes::<32>(concat!(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef"
        ));
        let px = hex_bytes::<32>(concat!(
            "6b17d1f2e12c4247f8bce6e563a440f2",
            "77037d812deb33a0f4a13945d898c296"
        ));
        let bad_y = [0u8; 32];
        assert!(ecdh_p256(&SecretKey::from_slice(&d).unwrap(), &px, &bad_y).is_err());
    }

    #[test]
    fn ecdh_rejects_coordinate_out_of_range() {
        let d = hex_bytes::<32>(concat!(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef"
        ));
        let py = hex_bytes::<32>(concat!(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e16",
            "2bce33576b315ececbb6406837bf51f5"
        ));
        // P itself is not < p.
        assert!(ecdh_p256(&SecretKey::from_slice(&d).unwrap(), &P, &py).is_err());
    }
}
