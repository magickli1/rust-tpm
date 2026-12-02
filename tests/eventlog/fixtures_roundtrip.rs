//! Synthetic fixture round-trips.

use rust_tpm::eventlog::{
    parse, synthetic_cel, synthetic_ima, synthetic_spec_id_and_event, EventLogFormat,
};

#[test]
fn tcg_cel_ima_synthetic() {
    let cases: [(Vec<u8>, EventLogFormat); 3] = [
        (synthetic_spec_id_and_event(), EventLogFormat::TcgBinary),
        (synthetic_cel(), EventLogFormat::Cel),
        (synthetic_ima(), EventLogFormat::Ima),
    ];
    for (raw, fmt) in cases {
        let log = parse(&raw, Some(fmt)).expect("parse");
        let back = log.to_bytes().expect("serialize");
        assert_eq!(raw, back);
    }
}
