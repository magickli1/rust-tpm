//! DictionaryAttackLockReset / DictionaryAttackParameters against a live swtpm.
//!
//! Expects swtpm listening on the TCTI from `TCTI` / `TPM2TOOLS_TCTI`, or the
//! default `swtpm:host=127.0.0.1,port=2321`.
//!
//! ```sh
//! # Terminal 1 — match tests/common SwtpmInstance flags (ports 2321/2322):
//! STATE=$(mktemp -d)
//! swtpm socket --tpm2 -p 2321 --ctrl type=tcp,port=2322 \
//!   --flags not-need-init --tpmstate "dir=${STATE}" \
//!   --locality allow-set-locality
//!
//! # Terminal 2:
//! cargo run --example dictionary_attack
//! ```

include!("support/connect.rs");

use rust_tpm::AuthHandle;

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    // Clear any failedTries before changing the recovery window.
    ctx.dictionary_attack_lock_reset(AuthHandle::Lockout)?;

    // maxTries=5, recoveryTime=1000s, lockoutRecovery=1000s — permissive for shared swtpm.
    ctx.dictionary_attack_parameters(AuthHandle::Lockout, 5, 1000, 1000)?;
    ctx.dictionary_attack_lock_reset(AuthHandle::Lockout)?;

    assert_eq!(ctx.get_random(8)?.as_bytes().len(), 8);
    println!("dictionary_attack: lock reset + parameters ok");
    Ok(())
}
