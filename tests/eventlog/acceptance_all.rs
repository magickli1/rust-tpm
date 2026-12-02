//! Fixture acceptance for Spec ID, CEL records, multi-bank replay, and ima-ng.
//!
//! TCG and CEL bytes are independent of the serializer (see `testdata/`).
//! `synthetic_*` must reproduce those bytes.

use rust_tpm::eventlog::{
    parse, replay, synthetic_cel, synthetic_ima, synthetic_spec_id_and_event, verify_pcr_read,
    CelContent, CelDigest, CelEntry, CelOpaqueTlv, EventLog, EventLogFormat, ImaNgMeasurement,
    PcrMatch, PcrReadView, ReplayOptions, EV_NO_ACTION,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

const SHA1_ALG: u16 = 0x0004;
const SHA256_ALG: u16 = 0x000B;
const SHA384_ALG: u16 = 0x000C;

fn extend(mut hasher: impl sha2::Digest, prev: &[u8], digest: &[u8]) -> Vec<u8> {
    hasher.update(prev);
    hasher.update(digest);
    hasher.finalize().to_vec()
}

fn tcg_fixture() -> &'static [u8] {
    include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/tcg/spec_id_event03.bin"
    ))
}

fn cel_fixture() -> &'static [u8] {
    include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/cel/cel_record_min.bin"
    ))
}

#[test]
fn el1_spec_id_fixture_digest_sizes() {
    let raw = tcg_fixture();
    assert_eq!(raw, synthetic_spec_id_and_event().as_slice());
    let log = parse(raw, Some(EventLogFormat::TcgBinary)).unwrap();
    let EventLog::TcgBinary(tcg) = &log else {
        panic!("tcg");
    };
    assert!(tcg.events[0].event_data.starts_with(b"Spec ID Event03\0"));
    assert_eq!(tcg.events[0].event_type, EV_NO_ACTION);
    assert_eq!(tcg.events[0].digests[0].digest.len(), 20);
    assert_eq!(
        tcg.digest_sizes
            .iter()
            .map(|d| (d.algorithm, d.size))
            .collect::<Vec<_>>(),
        vec![(SHA1_ALG, 20), (SHA256_ALG, 32), (SHA384_ALG, 48)]
    );
    assert_eq!(tcg.events[1].pcr_index, 7);
    assert_ne!(tcg.events[1].event_type, EV_NO_ACTION);
    assert_eq!(tcg.events[1].event_data, b"kernel");
    assert_eq!(tcg.events[1].digests.len(), 3);
    assert_eq!(log.to_bytes().unwrap(), raw);
}

#[test]
fn el1_malformed_spec_id_not_a_normal_event() {
    let bad = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/tcg/spec_id_malformed.bin"
    ));
    assert!(bad.windows(6).any(|w| w == b"kernel"));
    let err = parse(bad, Some(EventLogFormat::TcgBinary)).unwrap_err();
    assert!(
        err.to_string().contains("spec id"),
        "malformed Spec ID must not parse as an event: {err}"
    );
    let auto = parse(bad, None).unwrap_err();
    assert!(
        auto.to_string().contains("spec id"),
        "auto-detect must not treat a broken Spec ID as a normal event: {auto}"
    );

    let mut event_data = b"Spec ID Event03\0".to_vec();
    event_data.extend_from_slice(&[0u8; 24]);
    let mut flat = Vec::new();
    flat.extend_from_slice(&0u32.to_le_bytes());
    flat.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
    flat.extend_from_slice(&1u32.to_le_bytes());
    flat.extend_from_slice(&SHA256_ALG.to_le_bytes());
    flat.extend_from_slice(&[0u8; 32]);
    flat.extend_from_slice(&(event_data.len() as u32).to_le_bytes());
    flat.extend_from_slice(&event_data);
    assert!(
        parse(&flat, Some(EventLogFormat::TcgBinary)).is_err(),
        "Event2-only Spec ID payload is not a crypto-agile log"
    );
}

#[test]
fn el2_cel_fixture_decodes_pinned_content_types() {
    let log = parse(cel_fixture(), Some(EventLogFormat::Cel)).unwrap();
    let EventLog::Cel(cel) = log else {
        panic!("cel");
    };
    assert!(matches!(
        cel.entries[0].content,
        CelContent::CelVersion { major: 1, minor: 0 }
    ));
    match &cel.entries[1] {
        CelEntry {
            pcr_index: Some(7),
            digests,
            content:
                CelContent::PcClientStd {
                    event_type: 1,
                    event_data,
                },
            ..
        } => {
            assert_eq!(event_data, b"boot");
            assert_eq!(digests.len(), 2);
            assert_eq!(digests[0].algorithm, SHA256_ALG);
            assert_eq!(digests[1].algorithm, SHA384_ALG);
        }
        other => panic!("pc client record: {other:?}"),
    }
    match &cel.entries[2].content {
        CelContent::ImaTemplate {
            template_name,
            template_data,
        } => {
            assert_eq!(template_name, "ima-ng");
            assert_eq!(template_data, b"x");
        }
        other => panic!("ima template: {other:?}"),
    }
    assert!(matches!(
        &cel.entries[3].content,
        CelContent::Coswid { data } if data == b"coswid"
    ));
    assert!(matches!(
        &cel.entries[4].content,
        CelContent::Corim { data } if data == b"corim"
    ));
    match &cel.entries[5].content {
        CelContent::Unknown { type_id, raw } => {
            assert_eq!(*type_id, 0xDEAD);
            assert_eq!(raw, b"vendor");
        }
        other => panic!("unknown content: {other:?}"),
    }

    let mut with_extra = cel.clone();
    with_extra.entries[0].extra.push(CelOpaqueTlv {
        type_id: 0x20,
        value: vec![9, 8, 7],
    });
    let encoded = EventLog::Cel(with_extra).to_bytes().unwrap();
    let EventLog::Cel(parsed) = parse(&encoded, Some(EventLogFormat::Cel)).unwrap() else {
        panic!("cel");
    };
    assert_eq!(
        parsed.entries[0].extra,
        vec![CelOpaqueTlv {
            type_id: 0x20,
            value: vec![9, 8, 7],
        }]
    );
    assert!(matches!(
        parsed.entries[5].content,
        CelContent::Unknown {
            type_id: 0xDEAD,
            ..
        }
    ));
}

#[test]
fn el5_cel_fixture_bytes_round_trip() {
    let raw = cel_fixture();
    assert_eq!(
        raw,
        synthetic_cel().as_slice(),
        "serializer drifted from the in-tree CEL record"
    );
    let log = parse(raw, Some(EventLogFormat::Cel)).unwrap();
    assert_eq!(log.to_bytes().unwrap(), raw);
}

#[test]
fn el3_tcg_fixture_multibank_skips_ev_no_action() {
    let log = parse(tcg_fixture(), Some(EventLogFormat::TcgBinary)).unwrap();
    let EventLog::TcgBinary(tcg) = &log else {
        panic!("tcg");
    };
    assert!(tcg
        .events
        .iter()
        .any(|e| e.pcr_index == 7 && e.event_type == EV_NO_ACTION));
    let measure = tcg
        .events
        .iter()
        .find(|e| e.event_type != EV_NO_ACTION)
        .unwrap();
    let pcrs = replay(&log, &ReplayOptions::default()).unwrap();
    assert!(
        !pcrs.digests.keys().any(|(pcr, _)| *pcr == 0),
        "Spec ID must not extend PCR 0"
    );
    let digest = |alg| {
        measure
            .digests
            .iter()
            .find(|d| d.algorithm == alg)
            .unwrap()
            .digest
            .as_slice()
    };
    assert_eq!(
        pcrs.digests[&(7, SHA1_ALG)],
        extend(Sha1::new(), &[0u8; 20], digest(SHA1_ALG))
    );
    assert_eq!(
        pcrs.digests[&(7, SHA256_ALG)],
        extend(Sha256::new(), &[0u8; 32], digest(SHA256_ALG))
    );
    assert_eq!(
        pcrs.digests[&(7, SHA384_ALG)],
        extend(Sha384::new(), &[0u8; 48], digest(SHA384_ALG))
    );
    // tpm2_eventlog 5.6 `pcrs:` for this fixture (EV_NO_ACTION omitted).
    assert_eq!(
        hex_bytes(&pcrs.digests[&(7, SHA1_ALG)]),
        "b3e26c6ca6785f04dd7187293d802d5b16dad8c1"
    );
    assert_eq!(
        hex_bytes(&pcrs.digests[&(7, SHA256_ALG)]),
        "debb3e7acfff6dd18d501042273629f0b79cb206bb8c24f59f62ddb80849403b"
    );
    assert_eq!(
        hex_bytes(&pcrs.digests[&(7, SHA384_ALG)]),
        "7ffcc0a81dc6a20af674f83237e51cbf5d4bdaa41512790325408d417ea399fee5111e869331405497eee9b28e7fded3"
    );
}

fn hex_bytes(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[test]
fn el3_cel_fixture_multibank_replay() {
    let log = parse(cel_fixture(), Some(EventLogFormat::Cel)).unwrap();
    let pcrs = replay(&log, &ReplayOptions::default()).unwrap();
    assert_eq!(
        pcrs.digests[&(7, SHA256_ALG)],
        extend(Sha256::new(), &[0u8; 32], &[0x11; 32])
    );
    assert_eq!(
        pcrs.digests[&(7, SHA384_ALG)],
        extend(Sha384::new(), &[0u8; 48], &[0x22; 48])
    );
    assert!(!pcrs.digests.contains_key(&(7, SHA1_ALG)));

    let EventLog::Cel(mut cel) = log.clone() else {
        panic!("cel");
    };
    cel.entries.push(CelEntry {
        recnum: 9,
        pcr_index: Some(7),
        digests: vec![CelDigest {
            algorithm: SHA256_ALG,
            digest: vec![0xff; 32],
        }],
        content: CelContent::PcClientStd {
            event_type: EV_NO_ACTION,
            event_data: Vec::new(),
        },
        extra: Vec::new(),
    });
    let with_no_action = replay(&EventLog::Cel(cel), &ReplayOptions::default()).unwrap();
    assert_eq!(with_no_action, pcrs);
}

#[test]
fn el3_verify_pcr_read_match_and_mismatch() {
    let log = parse(tcg_fixture(), Some(EventLogFormat::TcgBinary)).unwrap();
    let expected = replay(&log, &ReplayOptions::default()).unwrap();
    let mut view = PcrReadView {
        digests: expected.digests.clone(),
    };
    let report = verify_pcr_read(&expected, &view);
    assert!(report.results.values().all(|r| *r == PcrMatch::Match));

    let key = (7u8, SHA256_ALG);
    view.digests.get_mut(&key).unwrap()[0] ^= 0xff;
    let report = verify_pcr_read(&expected, &view);
    match &report.results[&key] {
        PcrMatch::Mismatch { expected, actual } => assert_ne!(expected, actual),
        other => panic!("expected mismatch, got {other:?}"),
    }

    view.digests.remove(&key);
    let report = verify_pcr_read(&expected, &view);
    assert_eq!(report.results[&key], PcrMatch::Missing);
}

#[test]
fn el7_ima_ng_fixture_replay_pcr10() {
    let raw = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/ima/ima_ng_boot.txt"
    ));
    assert_eq!(
        raw,
        synthetic_ima().as_slice(),
        "ima-ng fixture drifted from the kernel field-array hash"
    );
    let log = parse(raw, Some(EventLogFormat::Ima)).unwrap();
    let EventLog::Ima(ima) = &log else {
        panic!("ima");
    };
    let entry = &ima.entries[0];
    assert_eq!(entry.pcr_index, 10);
    assert_eq!(entry.template_name, "ima-ng");
    let ImaNgMeasurement {
        file_hash_alg,
        file_hash,
        filename,
    } = entry.ima_ng.as_ref().unwrap();
    assert_eq!(file_hash_alg, "sha256");
    assert_eq!(filename, "boot_aggregate");
    assert_eq!(file_hash, &vec![0xab; 32]);
    assert_ne!(&entry.template_hash, file_hash);
    let pcrs = replay(
        &log,
        &ReplayOptions {
            pcr_filter: Some(vec![10]),
        },
    )
    .unwrap();
    assert_eq!(pcrs.digests.len(), 1);
    assert_eq!(
        pcrs.digests[&(10, SHA256_ALG)],
        extend(Sha256::new(), &[0u8; 32], &entry.template_hash)
    );
    assert_ne!(
        pcrs.digests[&(10, SHA256_ALG)],
        extend(Sha256::new(), &[0u8; 32], file_hash)
    );
}

#[test]
fn tcg_event2_cannot_use_a_digest_outside_the_spec_id_registry() {
    use rust_tpm::eventlog::EventLogError;
    let mut raw = tcg_fixture().to_vec();
    let spec_len = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize;
    let event2 = 32 + spec_len;
    let first_alg = event2 + 12;
    raw[first_alg..first_alg + 2].copy_from_slice(&0x00ffu16.to_le_bytes());
    assert!(matches!(
        parse(&raw, Some(EventLogFormat::TcgBinary)),
        Err(EventLogError::InvalidData {
            reason: "digest alg not in spec id"
        })
    ));

    let EventLog::TcgBinary(mut log) =
        parse(tcg_fixture(), Some(EventLogFormat::TcgBinary)).unwrap()
    else {
        panic!("TCG fixture");
    };
    log.events[1].digests[0].digest.pop();
    assert!(matches!(
        EventLog::TcgBinary(log).to_bytes(),
        Err(EventLogError::InvalidData {
            reason: "digest len"
        })
    ));
}

fn tlv(raw: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    raw.push(tag);
    raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw.extend_from_slice(payload);
}

#[test]
fn cel_rejects_ambiguous_and_malformed_records() {
    use rust_tpm::eventlog::EventLogError;
    const MAGIC: &[u8] = b"TCG_CEL\0";
    let mut record = MAGIC.to_vec();
    tlv(&mut record, 0, &9u64.to_le_bytes());
    let mut pcr = record.clone();
    tlv(&mut pcr, 1, &5u32.to_le_bytes());
    let mut content_type = pcr.clone();
    tlv(&mut content_type, 3, &2u32.to_le_bytes());
    let mut complete = content_type.clone();
    tlv(&mut complete, 4, b"\x03\0ima\x89");
    let mut digests = complete.clone();
    tlv(&mut digests, 2, b"");
    let cases: &[(&[u8], u8, &[u8], &str)] = &[
        (MAGIC, 4, b"", "cel record"),
        (MAGIC, 0xee, b"x", "cel record"),
        (MAGIC, 0, b"\x01", "cel recnum"),
        (&pcr, 1, b"\x06\0\0\0", "cel pcr"),
        (&digests, 2, b"", "cel digests"),
        (&content_type, 3, b"\x01\0\0\0", "cel content type"),
        (&complete, 4, b"x", "cel content"),
        (&content_type, 4, b"\x03", "cel ima template"),
        (&content_type, 4, b"\x03\0im", "cel ima template"),
        (&content_type, 4, b"\x03\0\xffma", "cel ima template"),
    ];
    for &(prefix, tag, malformed, reason) in cases {
        let mut raw = prefix.to_vec();
        tlv(&mut raw, tag, malformed);
        assert!(
            matches!(
                parse(&raw, Some(EventLogFormat::Cel)),
                Err(EventLogError::InvalidData { reason: actual }) if reason == actual
            ),
            "expected {reason} for TLV {tag}"
        );
    }
}

#[test]
fn ima_sig_keeps_the_signature_separate_from_the_filename() {
    let digest = "fa".repeat(48);
    let hash = "12".repeat(20);
    let raw = format!("10 {hash} ima-sig sha384:{digest} /usr/bin/example 03abcd\n");
    let log = parse(raw.as_bytes(), Some(EventLogFormat::Ima)).unwrap();
    let EventLog::Ima(ima) = &log else {
        panic!("IMA log");
    };
    let entry = &ima.entries[0];
    assert_eq!(
        entry.ima_ng.as_ref().unwrap(),
        &ImaNgMeasurement {
            file_hash_alg: "sha384".into(),
            file_hash: vec![0xfa; 48],
            filename: "/usr/bin/example".into()
        }
    );
    assert_eq!(log.to_bytes().unwrap(), raw.as_bytes());
}

#[test]
fn ima_rejects_bad_header_and_measurement_fields() {
    use rust_tpm::eventlog::EventLogError;
    let hash = "12".repeat(20);
    let digest = "9e".repeat(64);
    let malformed = [
        format!("10 {hash} ima-ng abc /bin/sh"),
        format!("10 {hash} ima-ng md5:0000 /bin/sh"),
        format!("10 {hash} ima-ng sha512:0000 /bin/sh"),
        format!("10 {hash} ima-ng sha512:{digest}"),
    ];
    let cases: &[(&[u8], &str)] = &[
        (b"\xff", "ima not utf-8"),
        (b"# comment only\n\n", "empty ima log"),
        (b"x 1234 ima /bin/sh", "ima pcr"),
        (b"10", "ima field"),
        (b"10 x ima /bin/sh", "odd hex"),
        (b"10 z1 ima /bin/sh", "bad hex"),
        (b"10 1z ima /bin/sh", "bad hex"),
        (malformed[0].as_bytes(), "ima-ng digest"),
        (malformed[1].as_bytes(), "ima-ng alg"),
        (malformed[2].as_bytes(), "ima-ng digest"),
        (malformed[3].as_bytes(), "ima-ng name"),
    ];
    for &(input, reason) in cases {
        assert!(
            matches!(
                parse(input, Some(EventLogFormat::Ima)),
                Err(EventLogError::InvalidData { reason: actual }) if reason == actual
            ),
            "expected {reason} for {input:?}"
        );
    }
}
