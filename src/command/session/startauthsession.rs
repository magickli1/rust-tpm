//! Session start and handle flush.

use zeroize::Zeroizing;

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::{Error, Result};
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::sessions::{session_key, AuthSession};
use crate::command::structures::{EncryptedSecret, Nonce, SymmetricDefinition};
use crate::command::tpmi::{HashingAlgorithm, SessionType};
use crate::tcti::Tcti;

/// `TPM2_StartAuthSession` outputs (`sessionHandle` and `nonceTPM` live in the session).
#[derive(Debug)]
#[non_exhaustive]
pub struct StartAuthSessionResponse {
    /// The started session, ready for an authorization slot.
    pub session: AuthSession,
}

impl<T: Tcti> Context<T> {
    /// Start an authorization session (`TPM2_StartAuthSession`).
    ///
    /// `nonceCaller` is generated with the digest size of `auth_hash` (≥ 16 bytes).
    /// A bound session derives its session key from the bind entity's authValue
    /// as set with [`Context::tr_set_auth`] (empty by default). When `tpm_key` is
    /// set, a salt is encrypted to that key and mixed into the session key.
    ///
    /// Pass the returned [`StartAuthSessionResponse::session`] to
    /// [`Context::execute_with_session`] or [`Context::execute_with_sessions`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{HashingAlgorithm, SessionType, StartupType, SymmetricDefinition};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// // Unsalted, unbound HMAC session (no parameter encryption).
    /// let mut session = ctx
    ///     .start_auth_session(
    ///         None,
    ///         None,
    ///         SessionType::Hmac,
    ///         SymmetricDefinition::Null,
    ///         HashingAlgorithm::Sha256,
    ///     )?
    ///     .session;
    ///
    /// let random = ctx.execute_with_session(Some(&mut session), |ctx| ctx.get_random(16))?;
    /// let _ = random;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error when `auth_hash` is `TPM_ALG_NULL`, the salt key is not
    /// an RSA or NIST P-256 decrypt key this crate can encrypt to, or the TPM
    /// rejects the command.
    pub fn start_auth_session(
        &mut self,
        tpm_key: Option<KeyHandle>,
        bind: Option<ObjectHandle>,
        session_type: SessionType,
        symmetric: SymmetricDefinition,
        auth_hash: HashingAlgorithm,
    ) -> Result<StartAuthSessionResponse> {
        if auth_hash == HashingAlgorithm::Null {
            return Err(Error::invalid("session authHash must not be TPM_ALG_NULL"));
        }
        let (encrypted_salt, salt) = match tpm_key {
            Some(key) => {
                let public = self.read_public(key)?;
                let salted =
                    crate::command::crypto::salt::encrypt_session_salt(&public.out_public)?;
                (salted.encrypted, salted.salt)
            }
            None => (EncryptedSecret::default(), Zeroizing::new(Vec::new())),
        };
        let tpm_key_handle = tpm_key.map_or(TPM_RH_NULL, KeyHandle::value);
        let bind_handle = bind.map_or(TPM_RH_NULL, ObjectHandle::value);
        let bind_name = bind.map(|b| self.name_of(b.value())).transpose()?;
        let nonce_caller = Nonce::random(auth_hash.digest_size().max(16))?;
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_START_AUTH_SESSION)
                .handle(tpm_key_handle)
                .handle(bind_handle)
                .param(&nonce_caller)
                .param(&encrypted_salt)
                .param(&session_type)
                .param(&symmetric)
                .param(&auth_hash)
                .response_handles(1)
                .creates_handle(),
        )?;
        let nonce_tpm: Nonce = rsp.read()?;
        rsp.finish()?;
        let bind_auth = bind.map(|b| self.auth_of(b.value()));
        let key = session_key(
            auth_hash,
            bind_auth.as_ref(),
            &salt,
            &nonce_tpm,
            &nonce_caller,
        )?;
        let expected_type = match session_type {
            SessionType::Hmac => TPM_HT_HMAC_SESSION,
            SessionType::Policy | SessionType::Trial => TPM_HT_POLICY_SESSION,
        };
        let handle = self.track_created(&rsp, &[expected_type], None, None)?;
        let session = AuthSession::started(
            session_type,
            handle,
            auth_hash,
            symmetric,
            nonce_caller,
            nonce_tpm,
            key,
            bind_name,
        );
        Ok(StartAuthSessionResponse { session })
    }
}
