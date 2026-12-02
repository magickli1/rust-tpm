//! Handle newtypes (mirrors `src/types/handles`).

use rust_tpm::types::{NvIndexHandle, ObjectHandle, PcrHandle};

#[test]
fn handle_constructors_resolve() {
    let _ = ObjectHandle::from(0u32);
    let _ = PcrHandle::pcr(0).expect("pcr0");
    let _ = NvIndexHandle::new(0x0100_0001).expect("nv");
}
