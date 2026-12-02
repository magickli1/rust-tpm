//! Public `Context::stir_random`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, SensitiveData};

#[test]
fn stir_random_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    ctx.stir_random(SensitiveData::try_from(vec![0xdeu8, 0xad]).unwrap())
        .unwrap();
}
