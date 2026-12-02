//! Object public builders (mirrors `src/types/object`).

use rust_tpm::types::{EccCurve, ObjectAttributes, PublicBuilder};

#[test]
fn public_builder_and_attributes_resolve() {
    let _ = ObjectAttributes::default();
    let _ = PublicBuilder::ecc_storage(EccCurve::NistP256).expect("ecc storage");
}
