//! JSON / human display helpers.

use serde_json::{json, Value};

use crate::eventlog::cel::CelContent;
use crate::eventlog::EventLog;

/// Stable JSON for machine output.
pub fn log_to_json(log: &EventLog) -> Value {
    match log {
        EventLog::TcgBinary(l) => {
            let events: Vec<Value> = l
                .events
                .iter()
                .map(|e| {
                    json!({
                        "pcr_index": e.pcr_index,
                        "event_type": e.event_type,
                        "digests": e.digests.iter().map(|d| json!({
                            "algorithm": d.algorithm,
                            "digest": hex_bytes(&d.digest),
                        })).collect::<Vec<_>>(),
                        "event_size": e.event_data.len(),
                    })
                })
                .collect();
            json!({ "format": "tcg", "events": events })
        }
        EventLog::Cel(l) => {
            let entries: Vec<Value> = l
                .entries
                .iter()
                .map(|e| match &e.content {
                    CelContent::CelVersion { major, minor } => {
                        json!({ "content_type": "cel_version", "major": major, "minor": minor })
                    }
                    CelContent::PcClientStd {
                        event_type,
                        event_data,
                    } => json!({
                        "content_type": "pc_client_std",
                        "pcr_index": e.pcr_index,
                        "event_type": event_type,
                        "event_size": event_data.len(),
                        "digests": e.digests.len(),
                    }),
                    CelContent::ImaTemplate {
                        template_name,
                        template_data,
                    } => json!({
                        "content_type": "ima_template",
                        "template_name": template_name,
                        "template_data_len": template_data.len(),
                    }),
                    CelContent::Coswid { data } => {
                        json!({ "content_type": "coswid", "length": data.len() })
                    }
                    CelContent::Corim { data } => {
                        json!({ "content_type": "corim", "length": data.len() })
                    }
                    CelContent::Unknown { type_id, raw } => json!({
                        "content_type": "unknown",
                        "type_id": type_id,
                        "length": raw.len(),
                    }),
                })
                .collect();
            json!({ "format": "cel", "entries": entries })
        }
        EventLog::Ima(l) => {
            let entries: Vec<Value> = l
                .entries
                .iter()
                .map(|e| {
                    json!({
                        "pcr_index": e.pcr_index,
                        "template_hash": hex_bytes(&e.template_hash),
                        "template_name": e.template_name,
                        "filedata_len": e.fields.len(),
                    })
                })
                .collect();
            json!({ "format": "ima", "entries": entries })
        }
    }
}

/// Human-readable lines (tools-ish field names).
pub fn log_to_human_lines(log: &EventLog) -> Vec<String> {
    match log {
        EventLog::TcgBinary(l) => l
            .events
            .iter()
            .map(|e| {
                format!(
                    "PCR {} type 0x{:08x} digests {}",
                    e.pcr_index,
                    e.event_type,
                    e.digests.len()
                )
            })
            .collect(),
        EventLog::Cel(l) => l
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| match &e.content {
                CelContent::CelVersion { major, minor } => {
                    format!("entry {i}: cel_version {major}.{minor}")
                }
                CelContent::PcClientStd { event_type, .. } => {
                    format!(
                        "entry {i}: pc_client_std pcr={:?} type 0x{event_type:08x} digests {}",
                        e.pcr_index,
                        e.digests.len()
                    )
                }
                CelContent::ImaTemplate { template_name, .. } => {
                    format!("entry {i}: ima_template {template_name}")
                }
                CelContent::Coswid { data } => {
                    format!("entry {i}: coswid len {}", data.len())
                }
                CelContent::Corim { data } => {
                    format!("entry {i}: corim len {}", data.len())
                }
                CelContent::Unknown { type_id, raw } => {
                    format!("entry {i}: unknown type 0x{type_id:x} len {}", raw.len())
                }
            })
            .collect(),
        EventLog::Ima(l) => l
            .entries
            .iter()
            .map(|e| {
                format!(
                    "PCR {} template {} hash {}",
                    e.pcr_index,
                    e.template_name,
                    hex_bytes(&e.template_hash)
                )
            })
            .collect(),
    }
}

fn hex_bytes(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::{
        parse, synthetic_cel, synthetic_ima, synthetic_spec_id_and_event, CelContent, EventLog,
        EventLogFormat,
    };

    #[test]
    fn json_and_human_for_all_formats() {
        let cases = [
            (synthetic_spec_id_and_event(), EventLogFormat::TcgBinary),
            (synthetic_cel(), EventLogFormat::Cel),
            (synthetic_ima(), EventLogFormat::Ima),
        ];
        for (raw, fmt) in cases {
            let log = parse(&raw, Some(fmt)).unwrap();
            assert_eq!(log.format(), fmt);
            let json = log_to_json(&log);
            let human = log_to_human_lines(&log);
            match fmt {
                EventLogFormat::TcgBinary => {
                    assert_eq!(json["format"], "tcg");
                    assert!(!human.is_empty());
                }
                EventLogFormat::Cel => {
                    assert_eq!(json["format"], "cel");
                    assert!(human
                        .iter()
                        .any(|l| { l.contains("cel_version") || l.contains("pc_client_std") }));
                }
                EventLogFormat::Ima => {
                    assert_eq!(json["format"], "ima");
                    assert!(human.iter().any(|l| l.contains("PCR")));
                }
            }
        }
    }

    #[test]
    fn cel_unknown_content_paths() {
        let log = EventLog::Cel(crate::eventlog::CelLog {
            entries: vec![crate::eventlog::CelEntry {
                recnum: 0,
                pcr_index: None,
                digests: Vec::new(),
                content: CelContent::Unknown {
                    type_id: 0x99,
                    raw: vec![1, 2, 3],
                },
                extra: Vec::new(),
            }],
        });
        let json = log_to_json(&log);
        assert_eq!(json["entries"][0]["content_type"], "unknown");
        let human = log_to_human_lines(&log);
        assert!(human[0].contains("unknown"));
        assert_eq!(hex_bytes(&[0xab, 0xcd]), "abcd");
    }
}
