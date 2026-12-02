use rust_tpm::eventlog::{parse, synthetic_cel, EventLogFormat};

#[test]
fn synthetic_cel_roundtrip() {
    let raw = synthetic_cel();
    let log = parse(&raw, Some(EventLogFormat::Cel)).expect("parse");
    assert_eq!(log.format(), EventLogFormat::Cel);
    assert_eq!(raw, log.to_bytes().expect("ser"));
}

#[test]
fn fixture_cel_min_parses() {
    let raw = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/cel/cel_record_min.bin"
    ));
    let log = parse(raw, Some(EventLogFormat::Cel)).expect("fixture");
    assert_eq!(log.format(), EventLogFormat::Cel);
}
