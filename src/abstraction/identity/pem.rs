//! Minimal PEM ↔ DER (CERTIFICATE blocks).

use crate::command::error::{Error, Result};

/// Decode a PEM or raw-DER certificate into DER bytes.
///
/// # Examples
///
/// ```
/// use rust_tpm::abstraction::identity::pem_to_der;
///
/// let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
/// assert_eq!(pem_to_der(&der).unwrap(), der);
///
/// let pem = b"-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
/// assert_eq!(pem_to_der(pem).unwrap(), der);
/// ```
pub fn pem_to_der(input: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(input).unwrap_or("");
    if !text.contains("-----BEGIN") {
        if input.first() == Some(&0x30) {
            return Ok(input.to_vec());
        }
        return Err(Error::InvalidInput {
            reason: "certificate is neither PEM nor DER",
        });
    }
    let mut b64 = String::new();
    let mut in_body = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_body = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_body {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err(Error::InvalidInput {
            reason: "empty PEM body",
        });
    }
    decode_base64(&b64)
}

/// Encode certificate DER as a `CERTIFICATE` PEM block (64-column base64).
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when `der` is empty or is not a DER SEQUENCE.
pub fn der_to_pem(der: &[u8]) -> Result<Vec<u8>> {
    if der.first() != Some(&0x30) {
        return Err(Error::InvalidInput {
            reason: "certificate DER must start with SEQUENCE",
        });
    }
    let b64 = encode_base64(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    let mut i = 0;
    while i < b64.len() {
        let end = (i + 64).min(b64.len());
        out.push_str(&b64[i..end]);
        out.push('\n');
        i = end;
    }
    out.push_str("-----END CERTIFICATE-----\n");
    Ok(out.into_bytes())
}

fn encode_base64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8) | u32::from(data[i + 2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = u32::from(data[i]) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn decode_base64(s: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::InvalidInput {
            reason: "invalid base64 length",
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        let pad = usize::from(c == b'=') + usize::from(d == b'=');
        let av = val(a).ok_or(Error::InvalidInput {
            reason: "bad base64",
        })?;
        let bv = val(b).ok_or(Error::InvalidInput {
            reason: "bad base64",
        })?;
        let cv = if c == b'=' {
            0u8
        } else {
            val(c).ok_or(Error::InvalidInput {
                reason: "bad base64",
            })?
        };
        let dv = if d == b'=' {
            0u8
        } else {
            val(d).ok_or(Error::InvalidInput {
                reason: "bad base64",
            })?
        };
        let n =
            (u32::from(av) << 18) | (u32::from(bv) << 12) | (u32::from(cv) << 6) | u32::from(dv);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_passthrough_and_pem() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        assert_eq!(pem_to_der(&der).unwrap(), der);
        let pem = "-----BEGIN CERTIFICATE-----
MAMCAQE=
-----END CERTIFICATE-----
";
        assert_eq!(pem_to_der(pem.as_bytes()).unwrap(), der);
        assert_eq!(der_to_pem(&der).unwrap(), pem.as_bytes());
        assert_eq!(pem_to_der(&der_to_pem(&der).unwrap()).unwrap(), der);
        assert!(der_to_pem(&[]).is_err());
        assert!(der_to_pem(&[0x31, 0x00]).is_err());
    }

    #[test]
    fn rejects_bad_base64_and_empty() {
        assert!(pem_to_der(b"not-pem-or-der").is_err());
        let empty = "-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----
";
        assert!(pem_to_der(empty.as_bytes()).is_err());
        let bad = "-----BEGIN CERTIFICATE-----
ab!!
-----END CERTIFICATE-----
";
        assert!(pem_to_der(bad.as_bytes()).is_err());
        let short = "-----BEGIN CERTIFICATE-----\nYWJ\n-----END CERTIFICATE-----\n";
        assert!(pem_to_der(short.as_bytes()).is_err());
        // one-pad path
        let one = "-----BEGIN CERTIFICATE-----\nMQ==\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_to_der(one.as_bytes()).unwrap(), [0x31]);
    }
}
