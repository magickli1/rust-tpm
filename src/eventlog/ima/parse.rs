//! IMA ascii line parser.
//!
//! `ima-ng` template bytes are what the kernel hashes, not the hex shown in
//! the ascii list. `d-ng` is `{alg}:\0` plus the raw file digest. `n-ng` is
//! the filename with spaces replaced by underscores and a trailing NUL.
//! Each field is prefixed with `le32(len)`. PCR extend uses the logged
//! template hash (the value the kernel extended). The helper below
//! recomputes that hash for fixtures.

use crate::eventlog::alg;
use crate::eventlog::error::EventLogError;

/// Parsed `ima-ng` / `ima-sig` measurement fields (`d-ng` and `n-ng`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaNgMeasurement {
    /// Hash name from the `d-ng` field (`sha256`, …).
    pub file_hash_alg: String,
    /// Raw file digest (not the template hash).
    pub file_hash: Vec<u8>,
    /// `n-ng` filename. For `ima-sig`, the signature tail is not included.
    pub filename: String,
}

/// One IMA measurement line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaEntry {
    /// PCR index (typically 10).
    pub pcr_index: u8,
    /// Template digest the kernel extended.
    pub template_hash: Vec<u8>,
    /// Template name (for example `ima-ng`).
    pub template_name: String,
    /// Remainder of the line after the template name.
    pub fields: String,
    /// Set when `template_name` is `ima-ng` or `ima-sig`.
    pub ima_ng: Option<ImaNgMeasurement>,
}

/// Parsed IMA log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImaLog {
    /// Ordered lines.
    pub entries: Vec<ImaEntry>,
}

/// True for `NN hex template ...` ascii layout.
pub fn looks_like_ima_ascii(bytes: &[u8]) -> bool {
    let s = match std::str::from_utf8(bytes) {
        Ok(t) => t.trim_start(),
        Err(_) => return false,
    };
    if s.is_empty() {
        return false;
    }
    let mut parts = s.split_whitespace();
    let pcr = parts.next().and_then(|p| p.parse::<u8>().ok());
    let Some(hash) = parts.next() else {
        return false;
    };
    pcr.is_some() && hash.chars().all(|c| c.is_ascii_hexdigit()) && hash.len() >= 8
}

fn parse_hex(s: &str) -> Result<Vec<u8>, EventLogError> {
    if !s.is_empty() && !s.len().is_multiple_of(2) {
        return Err(EventLogError::InvalidData { reason: "odd hex" });
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or(EventLogError::InvalidData { reason: "bad hex" })?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or(EventLogError::InvalidData { reason: "bad hex" })?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn hex_bytes(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn next_token(s: &str) -> Result<(&str, &str), EventLogError> {
    let s = s.trim_start();
    if s.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "ima field",
        });
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    let (tok, rest) = s.split_at(end);
    Ok((tok, rest.trim_start()))
}

fn file_hash_len(alg: &str) -> Option<usize> {
    match alg {
        "sha1" => Some(20),
        "sha256" => Some(32),
        "sha384" => Some(48),
        "sha512" => Some(64),
        _ => None,
    }
}

fn parse_ima_ng(fields: &str, sig_tail: bool) -> Result<ImaNgMeasurement, EventLogError> {
    let (dng, rest) = next_token(fields)?;
    let (file_hash_alg, hex) = dng.split_once(':').ok_or(EventLogError::InvalidData {
        reason: "ima-ng digest",
    })?;
    let expect = file_hash_len(file_hash_alg).ok_or(EventLogError::InvalidData {
        reason: "ima-ng alg",
    })?;
    let file_hash = parse_hex(hex)?;
    if file_hash.len() != expect {
        return Err(EventLogError::InvalidData {
            reason: "ima-ng digest",
        });
    }
    let filename = if sig_tail {
        let (name, _sig) = next_token(rest)?;
        name.to_string()
    } else if rest.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "ima-ng name",
        });
    } else {
        rest.to_string()
    };
    Ok(ImaNgMeasurement {
        file_hash_alg: file_hash_alg.to_string(),
        file_hash,
        filename,
    })
}

/// Recompute the `ima-ng` template digest the kernel extends into the PCR.
///
/// Field bytes are `le32(length) || data`. `d-ng` is `{alg}:\0` followed by
/// the raw file digest. `n-ng` is the filename with ASCII spaces replaced by
/// underscores and a trailing NUL.
///
/// # Errors
///
/// `template_alg` is not a SHA-1/256/384/512 id this crate can hash.
pub fn ima_ng_template_hash(
    template_alg: u16,
    file_hash_name: &str,
    file_hash: &[u8],
    filename: &str,
) -> Result<Vec<u8>, EventLogError> {
    let mut dng = Vec::with_capacity(file_hash_name.len() + 2 + file_hash.len());
    dng.extend_from_slice(file_hash_name.as_bytes());
    dng.push(b':');
    dng.push(0);
    dng.extend_from_slice(file_hash);
    let mut nng = filename.replace(' ', "_").into_bytes();
    nng.push(0);
    let dlen = u32::try_from(dng.len())
        .map_err(|_| EventLogError::InvalidData {
            reason: "ima-ng field",
        })?
        .to_le_bytes();
    let nlen = u32::try_from(nng.len())
        .map_err(|_| EventLogError::InvalidData {
            reason: "ima-ng field",
        })?
        .to_le_bytes();
    alg::hash_chunks(template_alg, &[&dlen, &dng, &nlen, &nng])
}

/// Parse ascii IMA measurements (one line per entry).
///
/// # Errors
///
/// A line is not UTF-8, is missing fields, or is named `ima-ng` / `ima-sig`
/// but the `d-ng` field is not `alg:hex`.
pub fn parse(bytes: &[u8]) -> Result<ImaLog, EventLogError> {
    let text = std::str::from_utf8(bytes).map_err(|_| EventLogError::InvalidData {
        reason: "ima not utf-8",
    })?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (pcr_text, rest) = next_token(line)?;
        let pcr_index = pcr_text
            .parse::<u8>()
            .map_err(|_| EventLogError::InvalidData { reason: "ima pcr" })?;
        let (hash_hex, rest) = next_token(rest)?;
        let (template_name, fields) = next_token(rest)?;
        let ima_ng = match template_name {
            "ima-ng" => Some(parse_ima_ng(fields, false)?),
            "ima-sig" => Some(parse_ima_ng(fields, true)?),
            _ => None,
        };
        entries.push(ImaEntry {
            pcr_index,
            template_hash: parse_hex(hash_hex)?,
            template_name: template_name.to_string(),
            fields: fields.to_string(),
            ima_ng,
        });
    }
    if entries.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "empty ima log",
        });
    }
    Ok(ImaLog { entries })
}

/// Serialize to ascii lines.
///
/// # Errors
///
/// This builder does not fail; the `Result` matches the other codecs.
pub fn serialize(log: &ImaLog) -> Result<Vec<u8>, EventLogError> {
    let mut out = String::new();
    for e in &log.entries {
        if e.fields.is_empty() {
            out.push_str(&format!(
                "{} {} {}\n",
                e.pcr_index,
                hex_bytes(&e.template_hash),
                e.template_name
            ));
        } else {
            out.push_str(&format!(
                "{} {} {} {}\n",
                e.pcr_index,
                hex_bytes(&e.template_hash),
                e.template_name,
                e.fields
            ));
        }
    }
    Ok(out.into_bytes())
}

/// `ima-ng` line whose template hash is the kernel field-array hash.
pub fn synthetic_ima() -> Vec<u8> {
    let file_hash = vec![0xabu8; 32];
    let filename = "boot_aggregate";
    let template_hash =
        ima_ng_template_hash(0x000B, "sha256", &file_hash, filename).expect("ima-ng template hash");
    let fields = format!("sha256:{} {filename}", hex_bytes(&file_hash));
    let log = ImaLog {
        entries: vec![ImaEntry {
            pcr_index: 10,
            template_hash,
            template_name: "ima-ng".into(),
            fields,
            ima_ng: Some(ImaNgMeasurement {
                file_hash_alg: "sha256".into(),
                file_hash,
                filename: filename.into(),
            }),
        }],
    };
    serialize(&log).expect("serialize")
}

#[cfg(test)]
mod tests {
    use sha2::Digest;

    use super::*;

    #[test]
    fn round_trip() {
        let raw = synthetic_ima();
        let log = parse(&raw).unwrap();
        let back = serialize(&log).unwrap();
        assert_eq!(raw, back);
        assert_eq!(log.entries[0].template_name, "ima-ng");
        assert!(log.entries[0].ima_ng.is_some());
    }

    /// Kernel `d-ng` / `n-ng` field bytes, hashed with the crate SHA-256.
    #[test]
    fn ima_ng_template_hash_matches_kernel_layout() {
        let file_hash = [0x11u8; 32];
        let filename = "boot aggregate";
        let got = ima_ng_template_hash(0x000B, "sha256", &file_hash, filename).unwrap();

        let mut dng = b"sha256:\0".to_vec();
        dng.extend_from_slice(&file_hash);
        let nng = b"boot_aggregate\0";
        assert_eq!(dng.len(), file_hash.len() + b"sha256:\0".len());
        let dlen = u32::try_from(dng.len()).unwrap().to_le_bytes();
        let nlen = u32::try_from(nng.len()).unwrap().to_le_bytes();
        let mut hasher = sha2::Sha256::new();
        hasher.update(dlen);
        hasher.update(&dng);
        hasher.update(nlen);
        hasher.update(nng);
        let expect = hasher.finalize().to_vec();
        assert_eq!(got, expect);

        let mut old_dng = b"sha256:".to_vec();
        old_dng.extend_from_slice(&file_hash);
        let old_nng = b"boot aggregate";
        let old_dlen = u32::try_from(old_dng.len()).unwrap().to_le_bytes();
        let old_nlen = u32::try_from(old_nng.len()).unwrap().to_le_bytes();
        let mut old = sha2::Sha256::new();
        old.update(old_dlen);
        old.update(&old_dng);
        old.update(old_nlen);
        old.update(old_nng);
        assert_ne!(got, old.finalize().to_vec());
    }
}
