//! Public `Context::dictionary_attack_lock_reset`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{AuthHandle, Context};

#[test]
fn dictionary_attack_lock_reset_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.dictionary_attack_lock_reset(AuthHandle::Lockout)
        .unwrap();
}
