//! CEL 1.0 record TLV.
//!
//! In-tree pin of the record model (little-endian, TPM byte order). A
//! redistributable public sample is not vendored; see `testdata/cel/PROVENANCE.md`.
//!
//! Structural type byte: 0 recnum (`u64`), 1 pcr (`u32`), 2 digests
//! (`u16` alg + registry digest), 3 content type (`u32`), 4 content.
//! Content-type ids: 0 `cel_version`, 1 `pc_client_std`, 2 `ima_template`,
//! 3 `coswid`, 4 `corim`. Any other content-type id is kept raw.
//! The `TCG_CEL\0` prefix exists so auto-detect can tell this container from
//! a TCG binary log.

use crate::eventlog::alg;
use crate::eventlog::error::EventLogError;

/// File magic (container prefix, not a CEL TLV).
pub const CEL_MAGIC: &[u8] = b"TCG_CEL\x00";

const TLV_RECNUM: u8 = 0;
const TLV_PCR: u8 = 1;
const TLV_DIGESTS: u8 = 2;
const TLV_CONTENT_TYPE: u8 = 3;
const TLV_CONTENT: u8 = 4;

const CONTENT_VERSION: u32 = 0;
const CONTENT_PC_CLIENT: u32 = 1;
const CONTENT_IMA: u32 = 2;
const CONTENT_COSWID: u32 = 3;
const CONTENT_CORIM: u32 = 4;

/// One digest inside a CEL record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CelDigest {
    /// TPM algorithm id.
    pub algorithm: u16,
    /// Digest bytes.
    pub digest: Vec<u8>,
}

/// Structural TLV this pin does not decode (preserved on the record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CelOpaqueTlv {
    /// Type byte outside 0..=4.
    pub type_id: u8,
    /// Raw value.
    pub value: Vec<u8>,
}

/// Decoded CEL content cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CelContent {
    /// `cel_version` major/minor.
    CelVersion {
        /// Major.
        major: u16,
        /// Minor.
        minor: u16,
    },
    /// PC Client standard event (`event_type` + event bytes).
    PcClientStd {
        /// `TCG_EVENTTYPE`.
        event_type: u32,
        /// Event payload after the type word.
        event_data: Vec<u8>,
    },
    /// IMA template name plus opaque template bytes.
    ImaTemplate {
        /// Template name (for example `ima-ng`).
        template_name: String,
        /// Bytes after the name.
        template_data: Vec<u8>,
    },
    /// CoSWID body, opaque at this layer.
    Coswid {
        /// Raw content.
        data: Vec<u8>,
    },
    /// CoRIM body, opaque at this layer.
    Corim {
        /// Raw content.
        data: Vec<u8>,
    },
    /// Content-type id outside the pinned set.
    Unknown {
        /// Content-type id.
        type_id: u32,
        /// Raw content.
        raw: Vec<u8>,
    },
}

/// One CEL record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CelEntry {
    /// Record number.
    pub recnum: u64,
    /// PCR index when the record carries one.
    pub pcr_index: Option<u32>,
    /// Digests to extend (empty for version / management records).
    pub digests: Vec<CelDigest>,
    /// Typed content.
    pub content: CelContent,
    /// Unknown structural TLVs, in order.
    pub extra: Vec<CelOpaqueTlv>,
}

/// Parsed CEL stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CelLog {
    /// Ordered records.
    pub entries: Vec<CelEntry>,
}

/// True when magic matches.
pub fn looks_like_cel(bytes: &[u8]) -> bool {
    bytes.starts_with(CEL_MAGIC)
}

fn read_exact<'a>(buf: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], EventLogError> {
    let end = off.checked_add(n).ok_or(EventLogError::InvalidData {
        reason: "length overflow",
    })?;
    if end > buf.len() {
        return Err(EventLogError::InvalidData {
            reason: "truncated cel tlv",
        });
    }
    let slice = &buf[*off..end];
    *off = end;
    Ok(slice)
}

fn read_u32(buf: &[u8], off: &mut usize) -> Result<u32, EventLogError> {
    let b = read_exact(buf, off, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(buf: &[u8], off: &mut usize) -> Result<u16, EventLogError> {
    let b = read_exact(buf, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn decode_digests(raw: &[u8]) -> Result<Vec<CelDigest>, EventLogError> {
    let mut off = 0usize;
    let mut out = Vec::new();
    while off < raw.len() {
        let algorithm = read_u16(raw, &mut off)?;
        let n = alg::tpm_digest_len(algorithm).ok_or(EventLogError::InvalidData {
            reason: "cel digest alg",
        })?;
        let digest = read_exact(raw, &mut off, n)?.to_vec();
        out.push(CelDigest { algorithm, digest });
    }
    Ok(out)
}

fn decode_content(type_id: u32, raw: &[u8]) -> Result<CelContent, EventLogError> {
    match type_id {
        CONTENT_VERSION => {
            if raw.len() != 4 {
                return Err(EventLogError::InvalidData {
                    reason: "cel version",
                });
            }
            let major = u16::from_le_bytes([raw[0], raw[1]]);
            let minor = u16::from_le_bytes([raw[2], raw[3]]);
            Ok(CelContent::CelVersion { major, minor })
        }
        CONTENT_PC_CLIENT => {
            if raw.len() < 4 {
                return Err(EventLogError::InvalidData {
                    reason: "cel pc client",
                });
            }
            let event_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            Ok(CelContent::PcClientStd {
                event_type,
                event_data: raw[4..].to_vec(),
            })
        }
        CONTENT_IMA => {
            if raw.len() < 2 {
                return Err(EventLogError::InvalidData {
                    reason: "cel ima template",
                });
            }
            let name_len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
            if raw.len() < 2 + name_len {
                return Err(EventLogError::InvalidData {
                    reason: "cel ima template",
                });
            }
            let template_name = std::str::from_utf8(&raw[2..2 + name_len])
                .map_err(|_| EventLogError::InvalidData {
                    reason: "cel ima template",
                })?
                .to_string();
            Ok(CelContent::ImaTemplate {
                template_name,
                template_data: raw[2 + name_len..].to_vec(),
            })
        }
        CONTENT_COSWID => Ok(CelContent::Coswid { data: raw.to_vec() }),
        CONTENT_CORIM => Ok(CelContent::Corim { data: raw.to_vec() }),
        other => Ok(CelContent::Unknown {
            type_id: other,
            raw: raw.to_vec(),
        }),
    }
}

fn encode_content(content: &CelContent) -> Result<(u32, Vec<u8>), EventLogError> {
    Ok(match content {
        CelContent::CelVersion { major, minor } => {
            let mut raw = Vec::with_capacity(4);
            raw.extend_from_slice(&major.to_le_bytes());
            raw.extend_from_slice(&minor.to_le_bytes());
            (CONTENT_VERSION, raw)
        }
        CelContent::PcClientStd {
            event_type,
            event_data,
        } => {
            let mut raw = Vec::with_capacity(4 + event_data.len());
            raw.extend_from_slice(&event_type.to_le_bytes());
            raw.extend_from_slice(event_data);
            (CONTENT_PC_CLIENT, raw)
        }
        CelContent::ImaTemplate {
            template_name,
            template_data,
        } => {
            let name = template_name.as_bytes();
            let name_len = u16::try_from(name.len()).map_err(|_| EventLogError::InvalidData {
                reason: "cel ima template",
            })?;
            let mut raw = Vec::with_capacity(2 + name.len() + template_data.len());
            raw.extend_from_slice(&name_len.to_le_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(template_data);
            (CONTENT_IMA, raw)
        }
        CelContent::Coswid { data } => (CONTENT_COSWID, data.clone()),
        CelContent::Corim { data } => (CONTENT_CORIM, data.clone()),
        CelContent::Unknown { type_id, raw } => (*type_id, raw.clone()),
    })
}

struct PartialRecord {
    recnum: Option<u64>,
    pcr_index: Option<u32>,
    digests: Option<Vec<CelDigest>>,
    content_type: Option<u32>,
    content: Option<Vec<u8>>,
    extra: Vec<CelOpaqueTlv>,
}

fn finish(partial: PartialRecord) -> Result<CelEntry, EventLogError> {
    let recnum = partial.recnum.ok_or(EventLogError::InvalidData {
        reason: "cel record",
    })?;
    let content_type = partial.content_type.ok_or(EventLogError::InvalidData {
        reason: "cel record",
    })?;
    let raw = partial.content.ok_or(EventLogError::InvalidData {
        reason: "cel record",
    })?;
    Ok(CelEntry {
        recnum,
        pcr_index: partial.pcr_index,
        digests: partial.digests.unwrap_or_default(),
        content: decode_content(content_type, &raw)?,
        extra: partial.extra,
    })
}

fn empty_partial() -> PartialRecord {
    PartialRecord {
        recnum: None,
        pcr_index: None,
        digests: None,
        content_type: None,
        content: None,
        extra: Vec::new(),
    }
}

/// Parse CEL bytes.
///
/// # Errors
///
/// Missing magic, truncated TLVs, or a record that has no content.
pub fn parse(bytes: &[u8]) -> Result<CelLog, EventLogError> {
    if !bytes.starts_with(CEL_MAGIC) {
        return Err(EventLogError::FormatMismatch { expected: "cel" });
    }
    let mut off = CEL_MAGIC.len();
    let mut entries = Vec::new();
    let mut partial = empty_partial();
    while off < bytes.len() {
        let type_id = read_exact(bytes, &mut off, 1)?[0];
        let length = read_u32(bytes, &mut off)? as usize;
        let value = read_exact(bytes, &mut off, length)?.to_vec();
        match type_id {
            TLV_RECNUM => {
                if partial.recnum.is_some() {
                    entries.push(finish(partial)?);
                    partial = empty_partial();
                }
                if value.len() != 8 {
                    return Err(EventLogError::InvalidData {
                        reason: "cel recnum",
                    });
                }
                let mut rec = [0u8; 8];
                rec.copy_from_slice(&value);
                partial.recnum = Some(u64::from_le_bytes(rec));
            }
            TLV_PCR | TLV_DIGESTS | TLV_CONTENT_TYPE | TLV_CONTENT if partial.recnum.is_none() => {
                return Err(EventLogError::InvalidData {
                    reason: "cel record",
                });
            }
            TLV_PCR => {
                if value.len() != 4 || partial.pcr_index.is_some() {
                    return Err(EventLogError::InvalidData { reason: "cel pcr" });
                }
                let mut pcr = [0u8; 4];
                pcr.copy_from_slice(&value);
                partial.pcr_index = Some(u32::from_le_bytes(pcr));
            }
            TLV_DIGESTS => {
                if partial.digests.is_some() {
                    return Err(EventLogError::InvalidData {
                        reason: "cel digests",
                    });
                }
                partial.digests = Some(decode_digests(&value)?);
            }
            TLV_CONTENT_TYPE => {
                if value.len() != 4 || partial.content_type.is_some() {
                    return Err(EventLogError::InvalidData {
                        reason: "cel content type",
                    });
                }
                let mut id = [0u8; 4];
                id.copy_from_slice(&value);
                partial.content_type = Some(u32::from_le_bytes(id));
            }
            TLV_CONTENT => {
                if partial.content.is_some() {
                    return Err(EventLogError::InvalidData {
                        reason: "cel content",
                    });
                }
                partial.content = Some(value);
            }
            other => {
                if partial.recnum.is_none() {
                    return Err(EventLogError::InvalidData {
                        reason: "cel record",
                    });
                }
                partial.extra.push(CelOpaqueTlv {
                    type_id: other,
                    value,
                });
            }
        }
    }
    if partial.recnum.is_some() {
        entries.push(finish(partial)?);
    }
    if entries.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "empty cel log",
        });
    }
    Ok(CelLog { entries })
}

fn push_tlv(out: &mut Vec<u8>, type_id: u8, value: &[u8]) {
    out.push(type_id);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

fn encode_digests(digests: &[CelDigest]) -> Result<Vec<u8>, EventLogError> {
    let mut raw = Vec::new();
    for d in digests {
        let n = alg::tpm_digest_len(d.algorithm).ok_or(EventLogError::InvalidData {
            reason: "cel digest alg",
        })?;
        if d.digest.len() != n {
            return Err(EventLogError::InvalidData {
                reason: "digest len",
            });
        }
        raw.extend_from_slice(&d.algorithm.to_le_bytes());
        raw.extend_from_slice(&d.digest);
    }
    Ok(raw)
}

/// Serialize CEL stream.
///
/// # Errors
///
/// A digest width disagrees with the TPM registry, or an opaque TLV uses a
/// structural type byte.
pub fn serialize(log: &CelLog) -> Result<Vec<u8>, EventLogError> {
    let mut out = Vec::new();
    out.extend_from_slice(CEL_MAGIC);
    for entry in &log.entries {
        push_tlv(&mut out, TLV_RECNUM, &entry.recnum.to_le_bytes());
        if let Some(pcr) = entry.pcr_index {
            push_tlv(&mut out, TLV_PCR, &pcr.to_le_bytes());
        }
        if !entry.digests.is_empty() {
            let raw = encode_digests(&entry.digests)?;
            push_tlv(&mut out, TLV_DIGESTS, &raw);
        }
        let (type_id, content) = encode_content(&entry.content)?;
        push_tlv(&mut out, TLV_CONTENT_TYPE, &type_id.to_le_bytes());
        push_tlv(&mut out, TLV_CONTENT, &content);
        for extra in &entry.extra {
            if extra.type_id <= TLV_CONTENT {
                return Err(EventLogError::InvalidData {
                    reason: "cel opaque tlv",
                });
            }
            push_tlv(&mut out, extra.type_id, &extra.value);
        }
    }
    Ok(out)
}

/// CEL bytes covering every pinned content type plus one unknown id.
pub fn synthetic_cel() -> Vec<u8> {
    let log = CelLog {
        entries: vec![
            CelEntry {
                recnum: 0,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::CelVersion { major: 1, minor: 0 },
                extra: Vec::new(),
            },
            CelEntry {
                recnum: 1,
                pcr_index: Some(7),
                digests: vec![
                    CelDigest {
                        algorithm: 0x000B,
                        digest: vec![0x11; 32],
                    },
                    CelDigest {
                        algorithm: 0x000C,
                        digest: vec![0x22; 48],
                    },
                ],
                content: CelContent::PcClientStd {
                    event_type: 1,
                    event_data: b"boot".to_vec(),
                },
                extra: Vec::new(),
            },
            CelEntry {
                recnum: 2,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::ImaTemplate {
                    template_name: "ima-ng".into(),
                    template_data: b"x".to_vec(),
                },
                extra: Vec::new(),
            },
            CelEntry {
                recnum: 3,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::Coswid {
                    data: b"coswid".to_vec(),
                },
                extra: Vec::new(),
            },
            CelEntry {
                recnum: 4,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::Corim {
                    data: b"corim".to_vec(),
                },
                extra: Vec::new(),
            },
            CelEntry {
                recnum: 5,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::Unknown {
                    type_id: 0xDEAD,
                    raw: b"vendor".to_vec(),
                },
                extra: Vec::new(),
            },
        ],
    };
    serialize(&log).expect("synthetic cel")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let raw = synthetic_cel();
        let log = parse(&raw).unwrap();
        let back = serialize(&log).unwrap();
        assert_eq!(raw, back);
        assert_eq!(log.entries.len(), 6);
    }
}
