use rust_tpm::eventlog::{parse, synthetic_ima, EventLogFormat};

#[test]
fn synthetic_ima_roundtrip() {
    let raw = synthetic_ima();
    let log = parse(&raw, Some(EventLogFormat::Ima)).expect("parse");
    assert_eq!(log.format(), EventLogFormat::Ima);
    assert_eq!(raw, log.to_bytes().expect("ser"));
}

#[test]
fn fixture_ima_ng_parses() {
    let raw = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/ima/ima_ng_boot.txt"
    ));
    let log = parse(raw, Some(EventLogFormat::Ima)).expect("fixture");
    assert_eq!(log.format(), EventLogFormat::Ima);
}
