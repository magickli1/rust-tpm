//! ECC (mirrors `src/types/algorithm/ecc`).

use rust_tpm::types::EccCurve;

#[test]
fn ecc_curve_resolves() {
    let _ = EccCurve::NistP256;
}
