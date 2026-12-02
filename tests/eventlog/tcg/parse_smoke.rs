use rust_tpm::eventlog::{parse, synthetic_spec_id_and_event, EventLogFormat};

#[test]
fn synthetic_tcg_roundtrip() {
    let raw = synthetic_spec_id_and_event();
    let log = parse(&raw, Some(EventLogFormat::TcgBinary)).expect("parse");
    assert_eq!(log.format(), EventLogFormat::TcgBinary);
    assert_eq!(raw, log.to_bytes().expect("ser"));
}

#[test]
fn fixture_spec_id_parses() {
    let raw = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/eventlog/testdata/tcg/spec_id_event03.bin"
    ));
    let log = parse(raw, Some(EventLogFormat::TcgBinary)).expect("fixture");
    assert_eq!(log.format(), EventLogFormat::TcgBinary);
}
