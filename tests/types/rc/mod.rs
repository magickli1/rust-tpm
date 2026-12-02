//! Response codes (mirrors `src/types/rc`).

use rust_tpm::types::{decode_response_code, ResponseCode};

#[test]
fn success_decodes() {
    let rc = ResponseCode::from(0u32);
    let decoded = decode_response_code(u32::from(rc));
    assert_eq!(u32::from(rc), 0);
    let _ = format!("{decoded:?}");
}
