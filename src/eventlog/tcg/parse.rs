//! TCG PC Client crypto-agile log.
//!
//! The first record is `TCG_PCR_EVENT` (fixed 20-byte SHA-1 digest, no count).
//! Its payload is the Spec ID event; `digestSizes` there is the only source of
//! later `TCG_PCR_EVENT2` digest widths. A broken Spec ID is rejected instead
//! of being read as a normal event.

use crate::types::interface_types::HashingAlgorithm;

use crate::eventlog::alg;
use crate::eventlog::error::EventLogError;

/// `EV_NO_ACTION` — not extended into a PCR.
pub const EV_NO_ACTION: u32 = 0x0000_0003;

/// One digest in a crypto-agile event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgDigest {
    /// TPM algorithm id (e.g. SHA256).
    pub algorithm: u16,
    /// Digest bytes.
    pub digest: Vec<u8>,
}

/// One algorithm width from the Spec ID `digestSizes` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgDigestSize {
    /// TPM algorithm id.
    pub algorithm: u16,
    /// Digest width in bytes.
    pub size: u16,
}

/// One event. The first entry is the Spec ID `TCG_PCR_EVENT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgEvent {
    /// PCR index.
    pub pcr_index: u32,
    /// `TCG_EVENTTYPE` value.
    pub event_type: u32,
    /// Digests carried in the log.
    pub digests: Vec<TcgDigest>,
    /// Raw event data.
    pub event_data: Vec<u8>,
}

/// Parsed TCG PC Client log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgBinaryLog {
    /// Spec ID algorithm → digest width, in log order.
    pub digest_sizes: Vec<TcgDigestSize>,
    /// Spec ID event, then crypto-agile events.
    pub events: Vec<TcgEvent>,
}

/// True when the first record is a Spec ID `TCG_PCR_EVENT`.
///
/// A broken Spec ID still matches so callers get a spec-id error instead of
/// an "unrecognized" miss or an Event2 interpretation.
pub fn looks_like_tcg(bytes: &[u8]) -> bool {
    const HDR: usize = 4 + 4 + 20 + 4;
    if bytes.len() < HDR + 16 {
        return false;
    }
    let event_type = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if event_type != EV_NO_ACTION {
        return false;
    }
    let sig = &bytes[HDR..HDR + 16];
    sig == b"Spec ID Event03\0" || sig == b"Spec ID Event02\0"
}

fn spec_id_err() -> EventLogError {
    EventLogError::InvalidData {
        reason: "malformed spec id",
    }
}

fn read_exact<'a>(buf: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], EventLogError> {
    let end = off.checked_add(n).ok_or(EventLogError::InvalidData {
        reason: "length overflow",
    })?;
    if end > buf.len() {
        return Err(EventLogError::InvalidData {
            reason: "truncated",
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

fn parse_spec_id(data: &[u8]) -> Result<Vec<TcgDigestSize>, EventLogError> {
    let mut off = 0usize;
    let sig = read_exact(data, &mut off, 16).map_err(|_| spec_id_err())?;
    if sig != b"Spec ID Event03\0" && sig != b"Spec ID Event02\0" {
        return Err(spec_id_err());
    }
    let _platform = read_u32(data, &mut off).map_err(|_| spec_id_err())?;
    let version = read_exact(data, &mut off, 4).map_err(|_| spec_id_err())?;
    let major = version[1];
    let uintn = version[3];
    if major != 2 || (uintn != 1 && uintn != 2) {
        return Err(spec_id_err());
    }
    let count = read_u32(data, &mut off).map_err(|_| spec_id_err())?;
    if count == 0 || count > 16 {
        return Err(spec_id_err());
    }
    let mut sizes: Vec<TcgDigestSize> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let algorithm = read_u16(data, &mut off).map_err(|_| spec_id_err())?;
        let size = read_u16(data, &mut off).map_err(|_| spec_id_err())?;
        let expect = alg::tpm_digest_len(algorithm).ok_or_else(spec_id_err)?;
        if size as usize != expect {
            return Err(spec_id_err());
        }
        if sizes.iter().any(|s| s.algorithm == algorithm) {
            return Err(spec_id_err());
        }
        sizes.push(TcgDigestSize { algorithm, size });
    }
    let vendor_len = read_exact(data, &mut off, 1).map_err(|_| spec_id_err())?[0] as usize;
    let _vendor = read_exact(data, &mut off, vendor_len).map_err(|_| spec_id_err())?;
    if off != data.len() {
        return Err(spec_id_err());
    }
    Ok(sizes)
}

fn parse_pcr_event(bytes: &[u8], off: &mut usize) -> Result<TcgEvent, EventLogError> {
    let pcr_index = read_u32(bytes, off)?;
    let event_type = read_u32(bytes, off)?;
    let digest = read_exact(bytes, off, 20)?.to_vec();
    let event_size = read_u32(bytes, off)? as usize;
    let event_data = read_exact(bytes, off, event_size)?.to_vec();
    Ok(TcgEvent {
        pcr_index,
        event_type,
        digests: vec![TcgDigest {
            algorithm: HashingAlgorithm::Sha1.id(),
            digest,
        }],
        event_data,
    })
}

fn parse_event2(
    bytes: &[u8],
    off: &mut usize,
    sizes: &[TcgDigestSize],
) -> Result<TcgEvent, EventLogError> {
    let pcr_index = read_u32(bytes, off)?;
    let event_type = read_u32(bytes, off)?;
    let count = read_u32(bytes, off)?;
    if count > 16 {
        return Err(EventLogError::InvalidData {
            reason: "digest count",
        });
    }
    let mut digests = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let algorithm = read_u16(bytes, off)?;
        let size = sizes
            .iter()
            .find(|s| s.algorithm == algorithm)
            .map(|s| s.size as usize)
            .ok_or(EventLogError::InvalidData {
                reason: "digest alg not in spec id",
            })?;
        let digest = read_exact(bytes, off, size)?.to_vec();
        digests.push(TcgDigest { algorithm, digest });
    }
    let event_size = read_u32(bytes, off)? as usize;
    let event_data = read_exact(bytes, off, event_size)?.to_vec();
    Ok(TcgEvent {
        pcr_index,
        event_type,
        digests,
        event_data,
    })
}

/// Parse a Spec ID crypto-agile log.
///
/// # Errors
///
/// Truncation, or a Spec ID event whose signature or `digestSizes` do not
/// match the PC Client layout (including a log that is only `TCG_PCR_EVENT2`).
pub fn parse(bytes: &[u8]) -> Result<TcgBinaryLog, EventLogError> {
    if bytes.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "empty tcg log",
        });
    }
    let mut off = 0usize;
    let spec_event = parse_pcr_event(bytes, &mut off)?;
    if spec_event.event_type != EV_NO_ACTION {
        return Err(spec_id_err());
    }
    let digest_sizes = parse_spec_id(&spec_event.event_data)?;
    let mut events = vec![spec_event];
    while off < bytes.len() {
        events.push(parse_event2(bytes, &mut off, &digest_sizes)?);
    }
    Ok(TcgBinaryLog {
        digest_sizes,
        events,
    })
}

fn write_event2(
    out: &mut Vec<u8>,
    ev: &TcgEvent,
    sizes: &[TcgDigestSize],
) -> Result<(), EventLogError> {
    out.extend_from_slice(&ev.pcr_index.to_le_bytes());
    out.extend_from_slice(&ev.event_type.to_le_bytes());
    out.extend_from_slice(&(ev.digests.len() as u32).to_le_bytes());
    for d in &ev.digests {
        let size = sizes
            .iter()
            .find(|s| s.algorithm == d.algorithm)
            .map(|s| s.size as usize)
            .ok_or(EventLogError::InvalidData {
                reason: "digest alg not in spec id",
            })?;
        if d.digest.len() != size {
            return Err(EventLogError::InvalidData {
                reason: "digest len",
            });
        }
        out.extend_from_slice(&d.algorithm.to_le_bytes());
        out.extend_from_slice(&d.digest);
    }
    out.extend_from_slice(&(ev.event_data.len() as u32).to_le_bytes());
    out.extend_from_slice(&ev.event_data);
    Ok(())
}

/// Serialize events to the Spec ID + `TCG_PCR_EVENT2` wire form.
///
/// # Errors
///
/// The first event is not a Spec ID record, or a later digest width disagrees
/// with `digestSizes`.
pub fn serialize(log: &TcgBinaryLog) -> Result<Vec<u8>, EventLogError> {
    if log.events.is_empty() {
        return Err(EventLogError::InvalidData {
            reason: "empty tcg log",
        });
    }
    let spec = &log.events[0];
    if spec.event_type != EV_NO_ACTION {
        return Err(spec_id_err());
    }
    let sizes = parse_spec_id(&spec.event_data)?;
    if sizes != log.digest_sizes {
        return Err(spec_id_err());
    }
    let digest = spec.digests.first().ok_or_else(spec_id_err)?;
    if digest.digest.len() != 20 {
        return Err(spec_id_err());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&spec.pcr_index.to_le_bytes());
    out.extend_from_slice(&spec.event_type.to_le_bytes());
    out.extend_from_slice(&digest.digest);
    out.extend_from_slice(&(spec.event_data.len() as u32).to_le_bytes());
    out.extend_from_slice(&spec.event_data);
    for ev in &log.events[1..] {
        write_event2(&mut out, ev, &sizes)?;
    }
    Ok(out)
}

fn spec_id_event03_body() -> Vec<u8> {
    let mut body = b"Spec ID Event03\0".to_vec();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&[0, 2, 0, 2]);
    let algs: [(u16, u16); 3] = [(0x0004, 20), (0x000B, 32), (0x000C, 48)];
    body.extend_from_slice(&(algs.len() as u32).to_le_bytes());
    for (alg, size) in algs {
        body.extend_from_slice(&alg.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
    }
    body.push(0);
    body
}

/// Spec ID Event03 (SHA-1, SHA-256, SHA-384) plus one PCR 7 measurement and
/// an `EV_NO_ACTION` event that replay must ignore.
pub fn synthetic_spec_id_and_event() -> Vec<u8> {
    let body = spec_id_event03_body();
    let digest_sizes = vec![
        TcgDigestSize {
            algorithm: 0x0004,
            size: 20,
        },
        TcgDigestSize {
            algorithm: 0x000B,
            size: 32,
        },
        TcgDigestSize {
            algorithm: 0x000C,
            size: 48,
        },
    ];
    let spec = TcgEvent {
        pcr_index: 0,
        event_type: EV_NO_ACTION,
        digests: vec![TcgDigest {
            algorithm: HashingAlgorithm::Sha1.id(),
            digest: vec![0u8; 20],
        }],
        event_data: body,
    };
    let measure = TcgEvent {
        pcr_index: 7,
        event_type: 0x0000_0001,
        digests: vec![
            TcgDigest {
                algorithm: 0x0004,
                digest: vec![0x11; 20],
            },
            TcgDigest {
                algorithm: 0x000B,
                digest: vec![0xab; 32],
            },
            TcgDigest {
                algorithm: 0x000C,
                digest: vec![0xcd; 48],
            },
        ],
        event_data: b"kernel".to_vec(),
    };
    let no_action = TcgEvent {
        pcr_index: 7,
        event_type: EV_NO_ACTION,
        digests: vec![
            TcgDigest {
                algorithm: 0x0004,
                digest: vec![0xff; 20],
            },
            TcgDigest {
                algorithm: 0x000B,
                digest: vec![0xff; 32],
            },
            TcgDigest {
                algorithm: 0x000C,
                digest: vec![0xee; 48],
            },
        ],
        event_data: b"StartupLocality".to_vec(),
    };
    let log = TcgBinaryLog {
        digest_sizes,
        events: vec![spec, measure, no_action],
    };
    // INVARIANT: `spec_id_event03_body` satisfies `parse_spec_id`.
    serialize(&log).expect("synthetic spec id")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let raw = synthetic_spec_id_and_event();
        let log = parse(&raw).unwrap();
        let back = serialize(&log).unwrap();
        assert_eq!(raw, back);
        assert_eq!(log.digest_sizes.len(), 3);
    }
}
