//! Authorization sessions: password, HMAC, and policy.
//!
//! A session is passed to [`crate::command::Context::execute_with_sessions`]; the
//! executor builds the command authorization area, verifies the response
//! HMAC, and rolls nonces. Salted sessions and parameter encryption use the
//! session symmetric definition.

use std::fmt;
use std::ops::BitOr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

use crate::command::crypto::{kdf, param};

pub use crate::command::crypto::kdf::MacAlgorithm;

use crate::command::constants::TPM_RS_PW;
use crate::command::error::{Error, Result};
use crate::command::handles::{PolicySession, SessionHandle};
use crate::command::structures::{Auth, Name, Nonce, SymmetricDefinition};
use crate::command::tpmi::{HashingAlgorithm, SessionType};
use crate::types::marshal::Encode;

/// Session attributes (`TPMA_SESSION`).
#[doc(alias = "TPMA_SESSION")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionAttributes(u8);

impl SessionAttributes {
    /// `continueSession`
    pub const CONTINUE_SESSION: Self = Self(0x01);
    /// `auditExclusive`
    pub const AUDIT_EXCLUSIVE: Self = Self(0x02);
    /// `auditReset`
    pub const AUDIT_RESET: Self = Self(0x04);
    /// `decrypt`: the first command parameter buffer is encrypted to the TPM.
    pub const DECRYPT: Self = Self(0x20);
    /// `encrypt`: the first response parameter buffer is encrypted by the TPM.
    pub const ENCRYPT: Self = Self(0x40);
    /// `audit`
    pub const AUDIT: Self = Self(0x80);

    /// Wrap raw bits.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }
    /// Raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }
    /// All bits of `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl Default for SessionAttributes {
    fn default() -> Self {
        Self::CONTINUE_SESSION
    }
}

impl BitOr for SessionAttributes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Which authorization a policy session has accumulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PolicyAuth {
    /// Neither PolicyAuthValue nor PolicyPassword: empty HMAC.
    #[default]
    None,
    /// PolicyAuthValue: HMAC keyed with the entity authValue.
    AuthValue,
    /// PolicyPassword: cleartext authValue.
    Password,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Password,
    Hmac,
    Policy,
    Trial,
}

/// An authorization session (`TPMS_AUTH_COMMAND` source).
///
/// `AuthSession::default()` is the password session (`TPM_RS_PW`).
#[derive(Clone)]
pub struct AuthSession {
    kind: Kind,
    handle: u32,
    auth_hash: HashingAlgorithm,
    symmetric: SymmetricDefinition,
    attributes: SessionAttributes,
    nonce_caller: Nonce,
    nonce_tpm: Nonce,
    session_key: Zeroizing<Vec<u8>>,
    bind: Option<Name>,
    active: Option<Arc<AtomicBool>>,
}

impl Default for AuthSession {
    fn default() -> Self {
        Self::password()
    }
}

impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("handle", &format_args!("0x{:08X}", self.handle))
            .field("type", &self.session_type())
            .field("auth_hash", &self.auth_hash)
            .field("attributes", &self.attributes)
            .field("bound", &self.bind.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthSession {
    /// Password session (`TPM_RS_PW`); the entity authValue is sent in clear.
    pub fn password() -> Self {
        Self {
            kind: Kind::Password,
            handle: TPM_RS_PW,
            auth_hash: HashingAlgorithm::Null,
            symmetric: SymmetricDefinition::Null,
            attributes: SessionAttributes::CONTINUE_SESSION,
            nonce_caller: Nonce::default(),
            nonce_tpm: Nonce::default(),
            session_key: Zeroizing::new(Vec::new()),
            bind: None,
            active: None,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors StartAuthSession outputs"
    )]
    pub(crate) fn started(
        session_type: SessionType,
        handle: u32,
        auth_hash: HashingAlgorithm,
        symmetric: SymmetricDefinition,
        nonce_caller: Nonce,
        nonce_tpm: Nonce,
        session_key: Zeroizing<Vec<u8>>,
        bind: Option<Name>,
    ) -> Self {
        Self {
            kind: match session_type {
                SessionType::Hmac => Kind::Hmac,
                SessionType::Policy => Kind::Policy,
                SessionType::Trial => Kind::Trial,
            },
            handle,
            auth_hash,
            symmetric,
            attributes: SessionAttributes::CONTINUE_SESSION,
            nonce_caller,
            nonce_tpm,
            session_key,
            bind,
            active: Some(Arc::new(AtomicBool::new(true))),
        }
    }

    /// Session handle for an active TPM session.
    pub fn handle(&self) -> Option<SessionHandle> {
        (!self.is_password() && !self.is_closed()).then(|| SessionHandle::from_tpm(self.handle))
    }

    /// Session type for an active TPM session.
    pub fn session_type(&self) -> Option<SessionType> {
        if self.is_closed() {
            return None;
        }
        match self.kind {
            Kind::Password => None,
            Kind::Hmac => Some(SessionType::Hmac),
            Kind::Policy => Some(SessionType::Policy),
            Kind::Trial => Some(SessionType::Trial),
        }
    }

    /// Policy session handle for `policy_*` commands.
    pub fn policy(&self) -> Result<PolicySession> {
        if self.is_closed() {
            return Err(Error::invalid("authorization session is closed"));
        }
        match self.kind {
            Kind::Policy | Kind::Trial => Ok(PolicySession::from_tpm(self.handle)),
            _ => Err(Error::invalid("session is not a policy or trial session")),
        }
    }

    /// Session hash algorithm.
    pub fn auth_hash(&self) -> HashingAlgorithm {
        self.auth_hash
    }

    /// Symmetric definition the session was started with.
    pub fn symmetric(&self) -> SymmetricDefinition {
        self.symmetric
    }

    /// Current session attributes.
    pub fn attributes(&self) -> SessionAttributes {
        self.attributes
    }

    /// Replace session attributes.
    ///
    /// `decrypt` / `encrypt` require a non-null session symmetric definition
    /// and are rejected when the command is built if that definition is `Null`.
    pub fn set_attributes(&mut self, attributes: SessionAttributes) {
        self.attributes = attributes;
    }

    /// Most recent TPM nonce.
    pub fn nonce_tpm(&self) -> &Nonce {
        &self.nonce_tpm
    }

    pub(crate) fn raw_handle(&self) -> u32 {
        self.handle
    }

    pub(crate) fn is_password(&self) -> bool {
        self.kind == Kind::Password
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| !active.load(Ordering::Relaxed))
    }

    pub(crate) fn close(&mut self) {
        if let Some(active) = &self.active {
            active.store(false, Ordering::Relaxed);
            self.session_key.zeroize();
        }
    }

    /// HMAC computed for this session in the current command.
    pub(crate) fn uses_hmac(&self, policy: PolicyAuth) -> bool {
        match self.kind {
            Kind::Hmac => true,
            Kind::Policy => policy == PolicyAuth::AuthValue,
            Kind::Password | Kind::Trial => false,
        }
    }

    /// Fresh nonceCaller for the next command.
    pub(crate) fn roll_caller_nonce(&mut self) -> Result<()> {
        if self.kind == Kind::Password {
            if self.wants_parameter_encryption() {
                return Err(Error::invalid(
                    "password sessions cannot encrypt parameters",
                ));
            }
            return Ok(());
        }
        if self.wants_parameter_encryption() {
            param::symmetric_can_encrypt(self.symmetric)?;
        }
        self.nonce_caller = Nonce::random(self.auth_hash.digest_size().max(16))?;
        Ok(())
    }

    fn wants_parameter_encryption(&self) -> bool {
        self.attributes.contains(SessionAttributes::DECRYPT)
            || self.attributes.contains(SessionAttributes::ENCRYPT)
    }

    /// `sessionKey || authValue` when this session authorizes a handle.
    ///
    /// Parameter encryption includes `authValue` even when the session is bound
    /// to that handle. The HMAC key does not.
    fn encryption_value(&self, entity_auth: &Auth, include_auth: bool) -> Zeroizing<Vec<u8>> {
        let mut key = Zeroizing::new(self.session_key.to_vec());
        if include_auth {
            key.extend_from_slice(entity_auth.as_bytes());
        }
        key
    }

    pub(crate) fn crypt_command_parameter(
        &self,
        parameter: &mut [u8],
        entity_auth: &Auth,
        include_auth: bool,
    ) -> Result<()> {
        let value = self.encryption_value(entity_auth, include_auth);
        param::crypt_first_parameter(
            self.symmetric,
            self.auth_hash,
            &value,
            &self.nonce_caller,
            &self.nonce_tpm,
            parameter,
            false,
        )
    }

    pub(crate) fn crypt_response_parameter(
        &self,
        parameter: &mut [u8],
        entity_auth: &Auth,
        include_auth: bool,
    ) -> Result<()> {
        let value = self.encryption_value(entity_auth, include_auth);
        param::crypt_first_parameter(
            self.symmetric,
            self.auth_hash,
            &value,
            &self.nonce_tpm,
            &self.nonce_caller,
            parameter,
            true,
        )
    }

    pub(crate) fn set_nonce_tpm(&mut self, nonce: Nonce) {
        self.nonce_tpm = nonce;
    }

    fn hmac_key(&self, entity_auth: &Auth, entity_name: Option<&Name>) -> Zeroizing<Vec<u8>> {
        let mut key = Zeroizing::new(self.session_key.to_vec());
        let bound_to_entity =
            self.kind == Kind::Hmac && self.bind.is_some() && self.bind.as_ref() == entity_name;
        if !bound_to_entity {
            key.extend_from_slice(entity_auth.as_bytes());
        }
        key
    }

    /// Append this session's `TPMS_AUTH_COMMAND`.
    ///
    /// `extra_nonces` are the nonceTPM values of a later decrypt or encrypt
    /// session, included only in the first authorizing session's command HMAC.
    pub(crate) fn encode_command_auth(
        &self,
        policy: PolicyAuth,
        cp_hash: Option<&[u8]>,
        entity_auth: &Auth,
        entity_name: Option<&Name>,
        out: &mut Vec<u8>,
        extra_nonces: &[&[u8]],
    ) -> Result<()> {
        crate::types::marshal::Encode::encode(&self.handle, out);
        crate::types::marshal::Encode::encode(&self.nonce_caller, out);
        crate::types::marshal::Encode::encode(&self.attributes.0, out);
        let attrs = [self.attributes.0];
        let hmac = match self.kind {
            Kind::Password => entity_auth.as_bytes().to_vec(),
            Kind::Policy if policy == PolicyAuth::Password => entity_auth.as_bytes().to_vec(),
            _ if self.uses_hmac(policy) => {
                let cp = cp_hash.ok_or(Error::invalid("cpHash unavailable for HMAC session"))?;
                let key = self.hmac_key(entity_auth, entity_name);
                let mut parts = vec![cp, self.nonce_caller.as_bytes(), self.nonce_tpm.as_bytes()];
                parts.extend_from_slice(extra_nonces);
                parts.push(&attrs);
                kdf::mac(MacAlgorithm::Hmac(self.auth_hash), &key, &parts)?
            }
            _ => Vec::new(),
        };
        (hmac.len() as u16).encode(out);
        out.extend_from_slice(&hmac);
        Ok(())
    }

    /// Expected response HMAC using `nonce_tpm` rather than the stored nonce.
    ///
    /// The caller commits the stored nonce only after this matches the TPM.
    pub(crate) fn response_hmac_at(
        &self,
        nonce_tpm: &Nonce,
        rp_hash: &[u8],
        response_attributes: u8,
        entity_auth: &Auth,
        entity_name: Option<&Name>,
    ) -> Result<Vec<u8>> {
        let key = self.hmac_key(entity_auth, entity_name);
        let attrs = [response_attributes];
        kdf::mac(
            MacAlgorithm::Hmac(self.auth_hash),
            &key,
            &[
                rp_hash,
                nonce_tpm.as_bytes(),
                self.nonce_caller.as_bytes(),
                &attrs,
            ],
        )
    }
}

/// HMAC when `alg` is a TPM hash, or AES-CMAC when it is [`MacAlgorithm::Cmac`].
///
/// # Errors
///
/// Returns an error when the hash is not implemented or the CMAC key is not 16 or 32 bytes.
pub fn compute_mac(alg: MacAlgorithm, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    kdf::mac(alg, key, parts)
}

/// `sessionKey = KDFa(authHash, bindAuth || salt, "ATH", nonceTPM, nonceCaller, digestBits)`.
///
/// Empty when the session is unbound and unsalted. A bound session with an
/// empty authValue still derives a key.
pub(crate) fn session_key(
    auth_hash: HashingAlgorithm,
    bind_auth: Option<&Auth>,
    salt: &[u8],
    nonce_tpm: &Nonce,
    nonce_caller: &Nonce,
) -> Result<Zeroizing<Vec<u8>>> {
    if bind_auth.is_none() && salt.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let mut material = Zeroizing::new(Vec::new());
    if let Some(auth) = bind_auth {
        material.extend_from_slice(auth.as_bytes());
    }
    material.extend_from_slice(salt);
    kdf::kdfa(
        auth_hash,
        &material,
        b"ATH",
        nonce_tpm,
        nonce_caller,
        (auth_hash.digest_size() * 8) as u32,
    )
}

fn flush_loaded_session<T: crate::tcti::Tcti, R>(
    ctx: &mut crate::command::Context<T>,
    session: &AuthSession,
    out: crate::command::error::Result<R>,
) -> crate::command::error::Result<R> {
    let flush = session.handle().map(|h| ctx.flush_context(h)).transpose();
    out.and_then(|value| flush.map(|_| value))
}

/// Start a policy session, run `f`, then flush the session handle (success or failure).
///
/// Uses `TPM2_StartAuthSession` (unsalted policy, SHA-256, `TPM_ALG_NULL` symmetric)
/// and `TPM2_FlushContext`.
pub fn with_owned_policy_session<T: crate::tcti::Tcti, R>(
    ctx: &mut crate::command::Context<T>,
    f: impl FnOnce(&mut crate::command::Context<T>) -> crate::command::error::Result<R>,
) -> crate::command::error::Result<R> {
    let mut session = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    let out = ctx.execute_with_session(Some(&mut session), f);
    flush_loaded_session(ctx, &session, out)
}

/// Start a policy session for the given PCR banks, run `f`, and flush the session.
///
/// The session runs `TPM2_PolicyPCR` with the current values of every selected PCR.
/// To migrate a SHA-256 index slice, pass a selection built with
/// [`PcrSelectionList::from_indices`](crate::types::PcrSelectionList::from_indices).
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM and an object authorized by a PCR policy.
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{
///     with_pcr_policy_session, HashingAlgorithm, ObjectHandle, PcrSelectionList, StartupType,
/// };
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 7])?;
/// let sealed = ObjectHandle::from(0x8000_0000u32);
///
/// // `TPM2_Unseal` succeeds only while PCR 0 and 7 still match the policy.
/// let plaintext = with_pcr_policy_session(&mut ctx, &selection, |ctx| ctx.unseal(sealed))?;
/// let _ = plaintext.as_bytes();
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns an error for an empty or unallocated PCR selection, a TPM or transport failure,
/// or an error from `f`.
pub fn with_pcr_policy_session<T: crate::tcti::Tcti, R>(
    ctx: &mut crate::command::Context<T>,
    selection: &crate::command::structures::PcrSelectionList,
    f: impl FnOnce(&mut crate::command::Context<T>) -> crate::command::error::Result<R>,
) -> crate::command::error::Result<R> {
    use crate::command::structures::Digest;

    if selection.is_empty()
        || selection
            .selections()
            .iter()
            .any(|bank| bank.select_bytes().iter().all(|byte| *byte == 0))
    {
        return Err(crate::command::Error::invalid(
            "PCR policy requires a nonempty selection for every bank",
        ));
    }
    let mut session = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    let policy_handle = session.policy()?;
    let out = ctx.execute_with_session(Some(&mut session), |ctx| {
        // An allocation change takes effect at reboot, which invalidates this session.
        ctx.require_allocated_pcrs(selection)?;
        ctx.policy_pcr(policy_handle, Digest::default(), selection.clone())?;
        f(ctx)
    });
    flush_loaded_session(ctx, &session, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hmac_session(bind: Option<Name>) -> AuthSession {
        AuthSession::started(
            SessionType::Hmac,
            0x0200_0000,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::Null,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            Zeroizing::new(vec![9u8; 32]),
            bind,
        )
    }

    #[test]
    fn password_session_area() {
        let s = AuthSession::default();
        assert!(s.is_password());
        assert!(s.handle().is_none());
        assert!(s.session_type().is_none());
        assert!(s.policy().is_err());
        let mut out = Vec::new();
        s.encode_command_auth(
            PolicyAuth::None,
            None,
            &Auth::try_from(b"pw".to_vec()).unwrap(),
            None,
            &mut out,
            &[],
        )
        .unwrap();
        assert_eq!(out, [0x40, 0, 0, 9, 0, 0, 1, 0, 2, b'p', b'w']);
    }

    #[test]
    fn hmac_session_area_and_response() {
        let mut s = hmac_session(None);
        assert_eq!(s.handle().unwrap().value(), 0x0200_0000);
        assert_eq!(s.session_type(), Some(SessionType::Hmac));
        assert!(s.uses_hmac(PolicyAuth::None));
        let auth = Auth::try_from(b"a".to_vec()).unwrap();
        let mut out = Vec::new();
        s.encode_command_auth(
            PolicyAuth::None,
            Some(&[7u8; 32]),
            &auth,
            None,
            &mut out,
            &[],
        )
        .unwrap();
        let expect = kdf::hmac(
            HashingAlgorithm::Sha256,
            &[&[9u8; 32][..], b"a"].concat(),
            &[&[7u8; 32], &[1u8; 32], &[2u8; 32], &[1]],
        )
        .unwrap();
        assert_eq!(&out[out.len() - 32..], &expect[..]);
        assert!(s
            .encode_command_auth(PolicyAuth::None, None, &auth, None, &mut Vec::new(), &[])
            .is_err());
        s.roll_caller_nonce().unwrap();
        assert_ne!(s.nonce_caller.as_bytes(), &[1u8; 32]);
        s.set_nonce_tpm(Nonce::try_from(vec![3u8; 32]).unwrap());
        assert_eq!(s.nonce_tpm().as_bytes(), &[3u8; 32]);
        let r = s
            .response_hmac_at(s.nonce_tpm(), &[0u8; 32], 1, &auth, None)
            .unwrap();
        assert_eq!(r.len(), 32);
        s.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::DECRYPT);
        assert!(s.roll_caller_nonce().is_err());
        assert!(format!("{s:?}").contains("0x02000000"));
    }

    #[test]
    fn bound_session_excludes_entity_auth() {
        let name = Name::try_from(vec![0, 0x0b, 1]).unwrap();
        let s = hmac_session(Some(name.clone()));
        let auth = Auth::try_from(b"x".to_vec()).unwrap();
        assert_eq!(s.hmac_key(&auth, Some(&name)).as_slice(), &[9u8; 32]);
        assert_eq!(s.hmac_key(&auth, None).len(), 33);
    }

    #[test]
    fn policy_sessions() {
        let s = AuthSession::started(
            SessionType::Policy,
            0x0300_0001,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::Null,
            Nonce::try_from(vec![1u8; 16]).unwrap(),
            Nonce::default(),
            Zeroizing::new(Vec::new()),
            None,
        );
        assert_eq!(s.policy().unwrap().value(), 0x0300_0001);
        assert!(!s.uses_hmac(PolicyAuth::None));
        assert!(s.uses_hmac(PolicyAuth::AuthValue));
        let auth = Auth::try_from(b"pw".to_vec()).unwrap();
        let mut out = Vec::new();
        s.encode_command_auth(PolicyAuth::Password, None, &auth, None, &mut out, &[])
            .unwrap();
        assert!(out.ends_with(&[0, 2, b'p', b'w']));
        let mut out = Vec::new();
        s.encode_command_auth(PolicyAuth::None, None, &auth, None, &mut out, &[])
            .unwrap();
        assert!(out.ends_with(&[1, 0, 0]));
        let trial = AuthSession::started(
            SessionType::Trial,
            0x0300_0002,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::AES_128_CFB,
            Nonce::default(),
            Nonce::default(),
            Zeroizing::new(Vec::new()),
            None,
        );
        assert_eq!(trial.session_type(), Some(SessionType::Trial));
        assert_eq!(trial.symmetric(), SymmetricDefinition::AES_128_CFB);
        assert_eq!(trial.auth_hash(), HashingAlgorithm::Sha256);
        assert!(trial
            .attributes()
            .contains(SessionAttributes::CONTINUE_SESSION));
        assert_eq!(
            SessionAttributes::from_bits(0x80).bits(),
            SessionAttributes::AUDIT.bits()
        );
        assert!(!SessionAttributes::AUDIT_EXCLUSIVE.contains(SessionAttributes::AUDIT_RESET));
        assert_eq!(
            SessionAttributes::default(),
            SessionAttributes::CONTINUE_SESSION
        );
    }

    #[test]
    fn session_key_derivation() {
        let n1 = Nonce::try_from(vec![1u8; 32]).unwrap();
        let n2 = Nonce::try_from(vec![2u8; 32]).unwrap();
        assert!(session_key(HashingAlgorithm::Sha256, None, &[], &n1, &n2)
            .unwrap()
            .is_empty());
        let bound = Auth::try_from(b"b".to_vec()).unwrap();
        let k = session_key(HashingAlgorithm::Sha256, Some(&bound), &[], &n1, &n2).unwrap();
        assert_eq!(k.len(), 32);
        let salted = session_key(HashingAlgorithm::Sha256, None, b"salt", &n1, &n2).unwrap();
        assert_eq!(salted.len(), 32);
        assert_ne!(salted.as_slice(), k.as_slice());
        let both = session_key(HashingAlgorithm::Sha256, Some(&bound), b"salt", &n1, &n2).unwrap();
        assert_ne!(both.as_slice(), salted.as_slice());
        let expect = kdf::kdfa(HashingAlgorithm::Sha256, b"bsalt", b"ATH", &n1, &n2, 256).unwrap();
        assert_eq!(both.as_slice(), expect.as_slice());
    }

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl crate::tcti::Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    #[test]
    fn owned_and_pcr_policy_session_helpers() {
        let start = crate::tcti::mock::responses::start_auth_session_response(0x0300_0005).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let selection = crate::command::structures::PcrSelectionList::from_indices(
            HashingAlgorithm::Sha256,
            &[0, 1],
        )
        .unwrap();
        let capability = crate::tcti::mock::responses::get_capability(
            false,
            &crate::command::structures::CapabilityData::AssignedPcr(selection.clone()),
        );
        let mut ctx = crate::command::Context::with_tcti(MockTcti {
            responses: vec![
                start.clone(),
                flush.clone(),
                start,
                capability,
                flush.clone(),
                flush.clone(),
                flush,
            ],
            i: 0,
        });
        let n = with_owned_policy_session(&mut ctx, |_c| Ok(9u32)).unwrap();
        assert_eq!(n, 9);
        let n = with_pcr_policy_session(&mut ctx, &selection, |_c| Ok(3u32)).unwrap();
        assert_eq!(n, 3);
    }

    struct Recording {
        responses: Vec<Vec<u8>>,
        i: usize,
        sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl crate::tcti::Tcti for Recording {
        fn transmit(&mut self, command: &[u8]) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            self.sent
                .lock()
                .expect("recording lock")
                .push(command.to_vec());
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    #[test]
    fn pcr_policy_session_keeps_non_sha256_banks() {
        let sha256 = [crate::command::structures::PcrSlot::try_from(0u8).unwrap()];
        let sha384 = [crate::command::structures::PcrSlot::try_from(1u8).unwrap()];
        let selection = crate::command::structures::PcrSelectionList::builder()
            .with_selection(HashingAlgorithm::Sha256, &sha256)
            .with_selection(HashingAlgorithm::Sha384, &sha384)
            .build()
            .unwrap();
        let start = crate::tcti::mock::responses::start_auth_session_response(0x0300_0005).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let capability = crate::tcti::mock::responses::get_capability(
            false,
            &crate::command::structures::CapabilityData::AssignedPcr(selection.clone()),
        );
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ctx = crate::command::Context::with_tcti(Recording {
            responses: vec![start, capability, flush.clone(), flush.clone(), flush],
            i: 0,
            sent: std::sync::Arc::clone(&sent),
        });
        let n = with_pcr_policy_session(&mut ctx, &selection, |_c| Ok(5u32)).unwrap();
        assert_eq!(n, 5);

        let mut wire = Vec::new();
        crate::types::marshal::Encode::encode(&selection, &mut wire);
        let commands = sent.lock().expect("recording lock");
        let cc = crate::command::constants::TPM_CC_POLICY_PCR.to_be_bytes();
        let policy = commands
            .iter()
            .find(|command| command.len() >= 10 && command[6..10] == cc)
            .expect("PolicyPCR command");
        assert!(
            policy.windows(wire.len()).any(|window| window == wire),
            "PolicyPCR must carry every selected bank"
        );
    }

    #[test]
    fn trial_policy_session_starts() {
        let start = crate::tcti::mock::responses::start_auth_session_response(0x0300_0007).unwrap();
        let mut ctx = crate::command::Context::with_tcti(MockTcti {
            responses: vec![start, crate::tcti::mock::responses::success_empty()],
            i: 0,
        });
        let started = ctx
            .start_auth_session(
                None,
                None,
                SessionType::Trial,
                SymmetricDefinition::Null,
                HashingAlgorithm::Sha256,
            )
            .unwrap();
        assert_eq!(started.session.session_type(), Some(SessionType::Trial));
        assert!(started.session.policy().is_ok());
    }

    #[test]
    fn parameter_encryption_roundtrip_and_null_symmetric() {
        let mut clear = vec![0u8, 4, 0x11, 0x22, 0x33, 0x44, 0xaa];
        let original = clear.clone();
        let value = [9u8; 32];
        let newer = [1u8; 32];
        let older = [2u8; 32];
        param::crypt_first_parameter(
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
            &value,
            &newer,
            &older,
            &mut clear,
            false,
        )
        .unwrap();
        assert_eq!(&clear[..2], &original[..2]);
        assert_ne!(&clear[2..6], &original[2..6]);
        assert_eq!(clear[6], 0xaa);
        param::crypt_first_parameter(
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
            &value,
            &newer,
            &older,
            &mut clear,
            true,
        )
        .unwrap();
        assert_eq!(clear, original);

        let mut xor = original.clone();
        param::crypt_first_parameter(
            SymmetricDefinition::Xor(HashingAlgorithm::Sha256),
            HashingAlgorithm::Sha256,
            &value,
            &newer,
            &older,
            &mut xor,
            false,
        )
        .unwrap();
        assert_ne!(&xor[2..6], &original[2..6]);
        param::crypt_first_parameter(
            SymmetricDefinition::Xor(HashingAlgorithm::Sha256),
            HashingAlgorithm::Sha256,
            &value,
            &newer,
            &older,
            &mut xor,
            false,
        )
        .unwrap();
        assert_eq!(xor, original);

        assert!(param::symmetric_can_encrypt(SymmetricDefinition::Null).is_err());
        let mut s = hmac_session(None);
        s.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::DECRYPT);
        assert!(s.roll_caller_nonce().is_err());
        s = AuthSession::started(
            SessionType::Hmac,
            0x0200_0000,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::AES_128_CFB,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            Zeroizing::new(vec![9u8; 32]),
            None,
        );
        s.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::ENCRYPT);
        s.roll_caller_nonce().unwrap();
    }

    #[test]
    fn mac_selector_keeps_sha256_hmac() {
        assert!(matches!(
            MacAlgorithm::from_algorithm_id(0x000B).unwrap(),
            MacAlgorithm::Hmac(HashingAlgorithm::Sha256)
        ));
        assert_eq!(
            MacAlgorithm::from_algorithm_id(0x003F).unwrap(),
            MacAlgorithm::Cmac
        );
        assert_eq!(
            MacAlgorithm::from_algorithm_id(0x0006).unwrap(),
            MacAlgorithm::Cmac
        );
        assert!(MacAlgorithm::from_algorithm_id(0).is_err());
        let key = hex_bytes("2b7e151628aed2a6abf7158809cf4f3c");
        let msg = hex_bytes("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            kdf::mac(MacAlgorithm::Cmac, &key, &[&msg]).unwrap(),
            hex_bytes("070a16b46b4d4144f79bdd9dd04a287c")
        );
        let hmac = kdf::hmac(
            HashingAlgorithm::Sha256,
            b"Jefe",
            &[b"what do ya want for nothing?"],
        )
        .unwrap();
        assert_eq!(
            kdf::mac(
                MacAlgorithm::Hmac(HashingAlgorithm::Sha256),
                b"Jefe",
                &[b"what do ya want for nothing?"]
            )
            .unwrap(),
            hmac
        );
    }

    #[test]
    fn response_nonce_updates_only_after_hmac() {
        use crate::command::handles::KeyHandle;
        use crate::command::structures::{MaxBuffer, Name};

        let mut session = AuthSession::started(
            SessionType::Hmac,
            0x0200_0001,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::Null,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            Zeroizing::new(vec![9u8; 32]),
            None,
        );
        let before = session.nonce_tpm().as_bytes().to_vec();
        struct Rec {
            response: Vec<u8>,
            command: Vec<u8>,
        }
        impl crate::tcti::Tcti for Rec {
            fn transmit(
                &mut self,
                command: &[u8],
            ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
                self.command = command.to_vec();
                Ok(self.response.clone())
            }
        }
        let bad = response_with_hmac(&Nonce::try_from(vec![4u8; 32]).unwrap(), &[0u8; 32]);
        let mut ctx = crate::command::Context::with_tcti(Rec {
            response: bad,
            command: Vec::new(),
        });
        ctx.track(
            0x8000_0001,
            Some(Name::try_from(vec![0x00, 0x0b, 0x01]).unwrap()),
            None,
        );
        let err = ctx.execute_with_session(Some(&mut session), |ctx| {
            ctx.hmac(
                KeyHandle::from_tpm(0x8000_0001),
                MaxBuffer::try_from(vec![1, 2, 3, 4]).unwrap(),
                HashingAlgorithm::Sha256,
            )
        });
        assert!(err.is_err());
        assert_eq!(session.nonce_tpm().as_bytes(), before);
    }

    #[test]
    fn salted_command_carries_encrypted_salt_and_encrypts_parameter() {
        use crate::command::handles::KeyHandle;
        use crate::command::structures::{
            AsymmetricScheme, Digest, MaxBuffer, Name, PublicBuilder, PublicKeyRsa,
            PublicParameters,
        };
        use crate::types::marshal::Encode;
        use crate::types::PublicUnique;

        let n = hex_bytes(concat!(
            "ad0f4b5c85aba42c4e191525680388678415a5ecc8edcf91d98576716a9739e1",
            "46e9a167e765b63232252940f4f19f067e8f3c68d9d019ac1f1b8d8d2dce78ad",
            "d4a2f0f1c87e91ec6b528bcca56356751f22d08d338f653fcd980b67264f7b75",
            "8332f7be995fbafa7e70ba1fe35d166062859f40cfeadb77e72dbe6b0c0e3975",
            "fea43507"
        ));
        let public = PublicBuilder::new(PublicParameters::Rsa {
            symmetric: SymmetricDefinition::Null,
            scheme: AsymmetricScheme::Null,
            key_bits: (n.len() * 8) as u16,
            exponent: 0,
        })
        .with_unique(PublicUnique::Rsa(PublicKeyRsa::try_from(n).unwrap()))
        .build()
        .unwrap();
        let read = crate::tcti::mock::responses::read_public(&public).unwrap();
        let start = crate::tcti::mock::responses::start_auth_session_response(0x0200_0003).unwrap();
        struct Rec {
            responses: Vec<Vec<u8>>,
            commands: Vec<Vec<u8>>,
            i: usize,
        }
        impl crate::tcti::Tcti for Rec {
            fn transmit(
                &mut self,
                command: &[u8],
            ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
                self.commands.push(command.to_vec());
                let r = self.responses.get(self.i).cloned().expect("mock empty");
                self.i += 1;
                Ok(r)
            }
        }
        let mut ctx = crate::command::Context::with_tcti(Rec {
            responses: vec![read, start],
            commands: Vec::new(),
            i: 0,
        });
        let started = ctx
            .start_auth_session(
                Some(KeyHandle::from_tpm(0x8000_0001)),
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .unwrap();
        assert_eq!(started.session.session_type(), Some(SessionType::Hmac));
        let start_cmd = &ctx.tcti.commands[1];
        assert_eq!(&start_cmd[10..14], &0x8000_0001u32.to_be_bytes());
        let nonce_len = u16::from_be_bytes([start_cmd[18], start_cmd[19]]) as usize;
        let salt_at = 20 + nonce_len;
        let salt_len = u16::from_be_bytes([start_cmd[salt_at], start_cmd[salt_at + 1]]) as usize;
        assert_eq!(salt_len, 132);
        ctx.tr_close(started.session.handle().unwrap());

        let mut session = AuthSession::started(
            SessionType::Hmac,
            0x0200_0001,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::AES_128_CFB,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            Zeroizing::new(vec![9u8; 32]),
            None,
        );
        session.set_attributes(
            SessionAttributes::CONTINUE_SESSION
                | SessionAttributes::DECRYPT
                | SessionAttributes::ENCRYPT,
        );
        struct Cap {
            command: Vec<u8>,
            response: Vec<u8>,
        }
        impl crate::tcti::Tcti for Cap {
            fn transmit(
                &mut self,
                command: &[u8],
            ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
                self.command = command.to_vec();
                let nonce_caller = nonce_caller_from_command(command);
                let new_nonce = Nonce::try_from(vec![5u8; 32]).unwrap();
                let mut plain = Vec::new();
                Digest::try_from(vec![7u8; 32]).unwrap().encode(&mut plain);
                let mut wire = plain.clone();
                param::crypt_first_parameter(
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                    &[9u8; 32],
                    new_nonce.as_bytes(),
                    &nonce_caller,
                    &mut wire,
                    false,
                )
                .unwrap();
                let rp = kdf::digest(
                    HashingAlgorithm::Sha256,
                    &[
                        &0u32.to_be_bytes(),
                        &crate::command::constants::TPM_CC_HMAC.to_be_bytes(),
                        &wire,
                    ],
                )
                .unwrap();
                let mac = kdf::mac(
                    MacAlgorithm::Hmac(HashingAlgorithm::Sha256),
                    &[9u8; 32],
                    &[&rp, new_nonce.as_bytes(), &nonce_caller, &[0x01]],
                )
                .unwrap();
                self.response = sessions_response(&wire, &new_nonce, &mac);
                Ok(self.response.clone())
            }
        }
        let mut ctx = crate::command::Context::with_tcti(Cap {
            command: Vec::new(),
            response: Vec::new(),
        });
        ctx.track(
            0x8000_0001,
            Some(Name::try_from(vec![0x00, 0x0b, 0x01]).unwrap()),
            None,
        );
        let out = ctx
            .execute_with_session(Some(&mut session), |ctx| {
                ctx.hmac(
                    KeyHandle::from_tpm(0x8000_0001),
                    MaxBuffer::try_from(vec![1, 2, 3, 4]).unwrap(),
                    HashingAlgorithm::Sha256,
                )
            })
            .unwrap();
        assert_eq!(out.as_bytes(), &[7u8; 32]);
        assert_eq!(session.nonce_tpm().as_bytes(), &[5u8; 32]);
        let cmd = &ctx.tcti.command;
        let auth_len = u32::from_be_bytes(cmd[14..18].try_into().unwrap()) as usize;
        let params = &cmd[18 + auth_len..];
        assert_eq!(&params[..2], &[0, 4]);
        assert_ne!(&params[2..6], &[1, 2, 3, 4]);
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn nonce_caller_from_command(command: &[u8]) -> Vec<u8> {
        let n = u16::from_be_bytes([command[22], command[23]]) as usize;
        command[24..24 + n].to_vec()
    }

    fn response_with_hmac(nonce: &Nonce, hmac: &[u8]) -> Vec<u8> {
        let mut params = Vec::new();
        crate::command::structures::Digest::default().encode(&mut params);
        sessions_response(&params, nonce, hmac)
    }

    fn sessions_response(params: &[u8], nonce: &Nonce, hmac: &[u8]) -> Vec<u8> {
        use crate::types::marshal::Encode;
        let mut body = Vec::new();
        body.extend_from_slice(&(params.len() as u32).to_be_bytes());
        body.extend_from_slice(params);
        nonce.encode(&mut body);
        body.push(0x01);
        (hmac.len() as u16).encode(&mut body);
        body.extend_from_slice(hmac);
        let size = (body.len() + 10) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&crate::command::constants::TPM_ST_SESSIONS.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend(body);
        out
    }
}
