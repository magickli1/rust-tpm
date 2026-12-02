//! Display smoke + TCG JSON Policy round-trips (feature `json`).

use crate::types::ac::AcOutput;
use crate::types::interface_types::HashingAlgorithm;
use crate::types::json::{from_json, to_json, TpmJson};
use crate::types::structures::{Auth, ClockInfo, Digest, PcrSelection, PcrSlot};

#[test]
fn display_digest_hex() {
    let d = Digest::try_from(vec![0x0a_u8, 0x0d, 0x82]).unwrap();
    assert_eq!(format!("{d}"), "Digest(0a0d82)");
    assert_eq!(format!("{d:?}"), "Digest(0a0d82)");
}

#[test]
fn display_hashing_algorithm() {
    assert_eq!(format!("{}", HashingAlgorithm::Sha256), "SHA256");
}

#[test]
fn auth_redaction_matches_cfg() {
    let a = Auth::try_from(vec![0xde, 0xad, 0xbe, 0xef]).unwrap();
    let shown = format!("{a}");
    let dbg = format!("{a:?}");
    if cfg!(debug_assertions) {
        assert!(
            shown.contains("deadbeef"),
            "debug Display should show hex: {shown}"
        );
        assert!(
            dbg.contains("deadbeef"),
            "debug Debug should show hex: {dbg}"
        );
    } else {
        assert!(
            shown.contains("REDACTED"),
            "release Display must redact: {shown}"
        );
        assert!(dbg.contains("REDACTED"), "release Debug must redact: {dbg}");
        assert!(!shown.contains("dead"), "release Display leaked bytes");
    }
}

#[test]
fn json_digest_round_trip_and_spec_hex() {
    // Spec §2.2.1 normal form example shape: "0a0d82fd00"
    let d = Digest::try_from(vec![0x0a, 0x0d, 0x82, 0xfd, 0x00]).unwrap();
    let s = to_json(&d).unwrap();
    assert_eq!(s, "\"0a0d82fd00\"");
    let back: Digest = from_json(&s).unwrap();
    assert_eq!(back, d);
    // Alternate form with 0x prefix
    let alt = Digest::from_json("\"0x0a0d82fd00\"").unwrap();
    assert_eq!(alt, d);
}

#[test]
fn json_hashing_algorithm_normal_and_aliases() {
    let h = HashingAlgorithm::Sha256;
    assert_eq!(to_json(&h).unwrap(), "\"SHA256\"");
    assert_eq!(
        HashingAlgorithm::from_json("\"sha256\"").unwrap(),
        HashingAlgorithm::Sha256
    );
    assert_eq!(
        HashingAlgorithm::from_json("\"TPM2_ALG_SHA256\"").unwrap(),
        HashingAlgorithm::Sha256
    );
    assert_eq!(
        HashingAlgorithm::from_json("\"0x000b\"").unwrap(),
        HashingAlgorithm::Sha256
    );
}

#[test]
fn json_clock_info_spec_example() {
    // Spec §2.4 example
    let raw = r#"{"clock":12345,"resetCount":20,"restartCount":0,"safe":"no"}"#;
    let c: ClockInfo = from_json(raw).unwrap();
    assert_eq!(
        c,
        ClockInfo {
            clock: 12345,
            reset_count: 20,
            restart_count: 0,
            safe: false,
        }
    );
    let out = to_json(&c).unwrap();
    let back: ClockInfo = from_json(&out).unwrap();
    assert_eq!(back, c);
    assert!(out.contains("\"safe\":\"no\""));
}

#[test]
fn json_pcr_selection_bit_indices() {
    // Spec §2.4: pcrSelect as set bit indices
    let sel = PcrSelection::new(
        HashingAlgorithm::Sha1,
        &[
            PcrSlot::try_from(0).unwrap(),
            PcrSlot::try_from(2).unwrap(),
            PcrSlot::try_from(4).unwrap(),
            PcrSlot::try_from(6).unwrap(),
        ],
    );
    let s = to_json(&sel).unwrap();
    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["hash"], "SHA1");
    assert_eq!(v["pcrSelect"], serde_json::json!([0, 2, 4, 6]));
    let back: PcrSelection = from_json(&s).unwrap();
    assert_eq!(back, sel);
}

#[test]
fn json_ac_output_round_trip() {
    let a = AcOutput { tag: 1, data: 0x20 };
    let s = to_json(&a).unwrap();
    assert_eq!(from_json::<AcOutput>(&s).unwrap(), a);
}

#[test]
fn json_auth_redacts_secrets() {
    let a = Auth::try_from(vec![1, 2, 3, 4]).unwrap();
    assert_eq!(to_json(&a).unwrap(), "\"[REDACTED]\"");
    assert!(Auth::from_json("\"[REDACTED]\"").is_err());
    // Explicit hex still accepted for import paths that opt in with real data.
    let loaded = Auth::from_json("\"01020304\"").unwrap();
    assert_eq!(loaded.as_bytes(), &[1, 2, 3, 4]);
}
