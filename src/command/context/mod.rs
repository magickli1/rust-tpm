//! `Context`: TPM command execution over a [`Tcti`].
//!
//! Part 3 command methods live in per-family modules at the crate root (`object/`,
//! `nv/`, `pcr/`, …). This module owns the executor pipeline, plus context save,
//! load, and evict.

mod contextload;
mod contextsave;
mod evictcontrol;
mod wire;

use std::collections::HashMap;
use std::time::Duration;

use crate::command::constants::*;
use crate::command::crypto::kdf;
use crate::command::error::{Error, ResponseCode, Result};
use crate::command::handles::{HandleRegistry, NvIndexHandle, ObjectHandle};
use crate::command::sessions::{AuthSession, PolicyAuth, SessionAttributes};
use crate::command::structures::{Auth, Digest, Name, Nonce, SymmetricDefinition};
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::{Tcti, TctiNameConf};
use crate::types::marshal::Reader;

pub use crate::command::ac::AcGetCapabilityResponse;
pub use crate::command::asymmetric::{
    CommitResponse, EcEphemeralResponse, EccEncryptResponse, EcdhKeyGenResponse, ZGen2PhaseResponse,
};
pub use crate::command::attest::{
    CertifyResponse, CertifyX509Response, GetTimeResponse, QuoteResponse,
};
pub use crate::command::capability::GetCapabilityResponse;
pub use crate::command::duplication::{DuplicateResponse, RewrapResponse};
pub use crate::command::field_upgrade::FieldUpgradeDataResponse;
pub use crate::command::hash_hmac::{
    HashResponse, SequenceCompleteResponse, SequenceStartResponse,
};
pub use crate::command::nv::NvReadPublicResponse;
pub use crate::command::object::{
    CreateLoadedResponse, CreatePrimaryResponse, CreateResponse, LoadResponse,
    MakeCredentialResponse, ReadPublicResponse,
};
pub use crate::command::pcr::{PcrAllocateResponse, PcrReadResponse};
pub use crate::command::policy::PolicyTicketResponse;
pub use crate::command::session::StartAuthSessionResponse;
pub use crate::command::symmetric::EncryptDecryptResponse;
pub use crate::command::testing::GetTestResultResponse;
pub use contextload::ContextLoadResponse;
pub(crate) use wire::{CommandRequest, Header, ResponseBody};

/// Submissions per command, including the first, for RETRY / YIELDED / TESTING.
const MAX_SUBMISSIONS: u32 = 5;
const RETRY_BACKOFF: Duration = Duration::from_millis(20);
const DRY_RUN: &str = "cp_hash dry run";

/// Owns a TCTI plus per-connection state (handle Names, authValues, session slots).
///
/// Part 3 commands are methods on this type. A rejected command is [`Error::Tpm`].
/// A transport failure before any byte is sent is [`Error::Tcti`]. A command that
/// may have reached the TPM without a complete response is [`Error::OutcomeUnknown`].
pub struct Context<T: Tcti> {
    pub(crate) tcti: T,
    pub(crate) handles: HandleRegistry,
    pub(crate) sessions: [Option<AuthSession>; 3],
    pub(crate) policy_auth: HashMap<u32, PolicyAuth>,
    pub(crate) dry_run: Option<(HashingAlgorithm, Option<Result<Digest>>)>,
}

impl Context<Box<dyn Tcti>> {
    /// Open the backend named by `conf` ([`TctiNameConf`]).
    ///
    /// Does not send `TPM2_Startup`. Call [`Context::startup`] when the TPM has
    /// not been started.
    ///
    /// # Errors
    ///
    /// Returns an error when that TCTI cannot be opened.
    pub fn new(conf: TctiNameConf) -> Result<Self> {
        Ok(Self::with_tcti(conf.open()?))
    }
}

impl<T: Tcti> Context<T> {
    /// Wrap an already-open [`Tcti`].
    ///
    /// Does not send `TPM2_Startup`. Call [`Context::startup`] when the TPM has
    /// not been started.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// // Needs feature `device` and a TPM character device.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::DeviceTcti;
    /// use rust_tpm::StartupType;
    ///
    /// let tcti = DeviceTcti::open("/dev/tpmrm0").expect("device");
    /// let mut ctx = Context::with_tcti(tcti);
    /// ctx.startup(StartupType::Clear).expect("startup");
    /// ```
    pub fn with_tcti(tcti: T) -> Self {
        Self {
            tcti,
            handles: HandleRegistry::default(),
            sessions: Default::default(),
            policy_auth: HashMap::new(),
            dry_run: None,
        }
    }

    /// Set the authValue used when authorizing `handle` (trailing zeros stripped).
    pub fn tr_set_auth(&mut self, handle: impl Into<ObjectHandle>, auth: Auth) -> Result<()> {
        self.handles.register(handle.into().value(), false).auth = auth.stripped();
        Ok(())
    }

    /// Import a TPM handle and cache its Name when the TPM stores its public area.
    pub fn tr_from_tpm_public(&mut self, raw: u32) -> Result<ObjectHandle> {
        match (raw >> 24) as u8 {
            TPM_HT_NV_INDEX => {
                let public = self.nv_read_public(NvIndexHandle::new(raw)?)?;
                let e = self.handles.register(raw, false);
                e.name = Some(public.nv_name);
                e.nv_public = Some(public.nv_public);
            }
            TPM_HT_TRANSIENT | TPM_HT_PERSISTENT => {
                let public = self.read_public(ObjectHandle::from(raw))?;
                self.handles.register(raw, false).name = Some(public.name);
            }
            _ => {}
        }
        Ok(ObjectHandle::from(raw))
    }

    /// Forget `handle` without a TPM call (it will not be flushed on drop).
    pub fn tr_close(&mut self, handle: impl Into<ObjectHandle>) {
        self.handles.remove(handle.into().value());
    }

    /// Name the Context holds for `handle` (computed for PCR/session/permanent handles).
    pub fn tr_get_name(&self, handle: impl Into<ObjectHandle>) -> Result<Name> {
        self.name_of(handle.into().value())
    }

    /// Run `f` with up to three sessions in the authorization slots.
    ///
    /// Session state (nonces) moves into the slots and back on return, including
    /// error paths. An empty slot on an auth-required handle uses a password session.
    pub fn execute_with_sessions<R>(
        &mut self,
        sessions: (
            Option<&mut AuthSession>,
            Option<&mut AuthSession>,
            Option<&mut AuthSession>,
        ),
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let (mut a, mut b, mut c) = sessions;
        let incoming = [
            a.as_deref_mut().map(std::mem::take),
            b.as_deref_mut().map(std::mem::take),
            c.as_deref_mut().map(std::mem::take),
        ];
        let saved = std::mem::replace(&mut self.sessions, incoming);
        let out = f(self);
        let [na, nb, nc] = std::mem::replace(&mut self.sessions, saved);
        for (dst, src) in [(a, na), (b, nb), (c, nc)] {
            if let (Some(dst), Some(src)) = (dst, src) {
                *dst = src;
            }
        }
        out
    }

    /// [`Context::execute_with_sessions`] with one session.
    pub fn execute_with_session<R>(
        &mut self,
        session: Option<&mut AuthSession>,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        self.execute_with_sessions((session, None, None), f)
    }

    /// `PolicyGetDigest` for the session currently loaded in `slot`.
    pub(crate) fn policy_digest_for_loaded_session(&mut self, slot: usize) -> Result<Digest> {
        let policy = self.sessions[slot]
            .as_mut()
            .ok_or_else(|| Error::invalid("no loaded session in slot"))?
            .policy()?;
        self.policy_get_digest(policy)
    }

    /// Run `f`, then flush `handle` (errors from the flush are returned only if `f` succeeded).
    pub fn execute_with_temporary_object<R>(
        &mut self,
        handle: impl Into<ObjectHandle>,
        f: impl FnOnce(&mut Self, ObjectHandle) -> Result<R>,
    ) -> Result<R> {
        let handle = handle.into();
        let out = f(self, handle);
        let flushed = self.flush_context(handle);
        let v = out?;
        flushed?;
        Ok(v)
    }

    /// cpHash of the first command `f` issues, without sending it.
    ///
    /// A decrypt session whose symmetric algorithm is not `TPM_ALG_NULL` contributes
    /// the encrypted first TPM2B, using the nonces already stored on that session.
    /// `TPM_ALG_NULL` leaves the parameters unchanged.
    pub fn cp_hash<R>(
        &mut self,
        hash: HashingAlgorithm,
        f: impl FnOnce(&mut Self) -> Result<R>,
    ) -> Result<Digest> {
        if self.dry_run.is_some() {
            return Err(Error::invalid("cp_hash cannot be nested"));
        }
        self.dry_run = Some((hash, None));
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self)));
        let captured = self.dry_run.take().and_then(|(_, d)| d);
        let out = out.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        match (captured, out) {
            (Some(d), _) => d,
            (None, Err(e)) => Err(e),
            (None, Ok(_)) => Err(Error::invalid("closure issued no TPM command")),
        }
    }

    pub(crate) fn name_of(&self, handle: u32) -> Result<Name> {
        match (handle >> 24) as u8 {
            TPM_HT_NV_INDEX | TPM_HT_TRANSIENT | TPM_HT_PERSISTENT => self
                .handles
                .get(handle)
                .and_then(|e| e.name.clone())
                .ok_or(Error::invalid(
                    "handle Name unknown; call tr_from_tpm_public before HMAC/policy use",
                )),
            _ => Ok(Name::from_handle(handle)),
        }
    }

    pub(crate) fn auth_of(&self, handle: u32) -> Auth {
        self.handles
            .get(handle)
            .map(|e| e.auth.clone())
            .unwrap_or_default()
    }

    fn cp_hash_bytes(&self, hash: HashingAlgorithm, request: &CommandRequest) -> Result<Vec<u8>> {
        let parameters = self.parameters_for_cp_hash(request)?;
        self.cp_hash_of(hash, request, &parameters)
    }

    /// Command parameters as cpHash and the command HMAC see them.
    ///
    /// Mirrors the decrypt-session selection in [`Self::execute_in_slots`]. A null
    /// symmetric definition does not encrypt, so callers that cannot parameter-encrypt
    /// keep the pre-encryption cpHash.
    fn parameters_for_cp_hash(&self, request: &CommandRequest) -> Result<Vec<u8>> {
        let mut parameters = request.parameters.clone();
        let auth_count = request.handles.iter().filter(|(_, auth)| *auth).count();
        let used_slots = self
            .sessions
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |i| i + 1);
        let mut n_sessions = auth_count;
        while n_sessions < used_slots {
            let keep = self.sessions[n_sessions].as_ref().is_some_and(|session| {
                let a = session.attributes();
                a.contains(SessionAttributes::AUDIT)
                    || a.contains(SessionAttributes::AUDIT_EXCLUSIVE)
                    || a.contains(SessionAttributes::AUDIT_RESET)
                    || a.contains(SessionAttributes::DECRYPT)
                    || a.contains(SessionAttributes::ENCRYPT)
            });
            if !keep {
                break;
            }
            n_sessions += 1;
        }
        let mut decrypt_at = None;
        for (i, slot) in self.sessions.iter().enumerate().take(n_sessions) {
            let Some(session) = slot else {
                continue;
            };
            if session.attributes().contains(SessionAttributes::DECRYPT)
                && decrypt_at.replace(i).is_some()
            {
                return Err(Error::invalid("more than one decrypt session"));
            }
        }
        let Some(i) = decrypt_at else {
            return Ok(parameters);
        };
        let Some(session) = self.sessions[i].as_ref() else {
            return Ok(parameters);
        };
        if session.symmetric() == SymmetricDefinition::Null {
            return Ok(parameters);
        }
        let handle = request
            .handles
            .iter()
            .filter(|(_, auth)| *auth)
            .nth(i)
            .map(|(handle, _)| *handle);
        let auth = handle.map(|h| self.auth_of(h)).unwrap_or_default();
        session.crypt_command_parameter(&mut parameters, &auth, handle.is_some())?;
        Ok(parameters)
    }

    fn cp_hash_of(
        &self,
        hash: HashingAlgorithm,
        request: &CommandRequest,
        parameters: &[u8],
    ) -> Result<Vec<u8>> {
        let cc = request.code.to_be_bytes();
        let names = request
            .handles
            .iter()
            .map(|(h, _)| self.name_of(*h))
            .collect::<Result<Vec<_>>>()?;
        let mut parts: Vec<&[u8]> = vec![&cc];
        parts.extend(names.iter().map(|n| n.as_bytes()));
        parts.push(parameters);
        kdf::digest(hash, &parts)
    }

    /// Send `request` and return verified response parameters.
    pub(crate) fn execute(&mut self, request: CommandRequest) -> Result<ResponseBody> {
        if let Some((hash, captured)) = self.dry_run.as_ref() {
            if captured.is_none() {
                let hash = *hash;
                let cp = self.cp_hash_bytes(hash, &request).map(Digest::from_vec);
                self.dry_run = Some((hash, Some(cp)));
            }
            return Err(Error::invalid(DRY_RUN));
        }
        let mut slots = std::mem::take(&mut self.sessions);
        let out = self.execute_in_slots(&request, &mut slots);
        self.sessions = slots;
        out
    }

    fn execute_in_slots(
        &mut self,
        request: &CommandRequest,
        slots: &mut [Option<AuthSession>; 3],
    ) -> Result<ResponseBody> {
        type ResponseAuthRecord = (Nonce, u8, Vec<u8>);
        type ParsedSessionResponse = (Vec<u8>, Vec<ResponseAuthRecord>);

        let cc = CommandCode::from(request.code);
        let auth_handles: Vec<u32> = request
            .handles
            .iter()
            .filter(|(_, a)| *a)
            .map(|(h, _)| *h)
            .collect();
        let used_slots = slots.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
        // A loaded session that does not authorize a handle and is not audit
        // or parameter encryption is omitted. Policy commands pass the session
        // as a handle; sending it again as an idle auth session is TPM_RC_ATTRIBUTES.
        let mut n_sessions = auth_handles.len();
        while n_sessions < used_slots {
            let keep = slots[n_sessions].as_ref().is_some_and(|s| {
                let a = s.attributes();
                a.contains(SessionAttributes::AUDIT)
                    || a.contains(SessionAttributes::AUDIT_EXCLUSIVE)
                    || a.contains(SessionAttributes::AUDIT_RESET)
                    || a.contains(SessionAttributes::DECRYPT)
                    || a.contains(SessionAttributes::ENCRYPT)
            });
            if !keep {
                break;
            }
            n_sessions += 1;
        }
        if slots
            .iter()
            .take(n_sessions)
            .flatten()
            .any(AuthSession::is_closed)
        {
            return Err(Error::invalid("authorization session is closed"));
        }
        let mut defaults: [AuthSession; 3] = Default::default();
        let mut sessions: Vec<&mut AuthSession> = slots
            .iter_mut()
            .zip(defaults.iter_mut())
            .take(n_sessions)
            .map(|(slot, pw)| match slot.as_mut() {
                Some(s) => s,
                None => pw,
            })
            .collect();

        struct Entity {
            auth: Auth,
            name: Option<Name>,
            policy: PolicyAuth,
            authorizes: bool,
        }
        let mut entities = Vec::with_capacity(n_sessions);
        for (i, s) in sessions.iter().enumerate() {
            let entity = auth_handles.get(i).copied();
            if s.is_password() && entity.is_none() {
                return Err(Error::invalid(
                    "password session supplied for a slot without an auth handle",
                ));
            }
            let policy = self
                .policy_auth
                .get(&s.raw_handle())
                .copied()
                .unwrap_or_default();
            let (auth, name) = match entity {
                Some(h) => (self.auth_of(h), self.name_of(h).ok()),
                None => (Auth::default(), None),
            };
            entities.push(Entity {
                auth,
                name,
                policy,
                authorizes: entity.is_some(),
            });
        }

        let mut decrypt_at = None;
        let mut encrypt_at = None;
        for (i, s) in sessions.iter().enumerate() {
            let a = s.attributes();
            if a.contains(SessionAttributes::DECRYPT) && decrypt_at.replace(i).is_some() {
                return Err(Error::invalid("more than one decrypt session"));
            }
            if a.contains(SessionAttributes::ENCRYPT) && encrypt_at.replace(i).is_some() {
                return Err(Error::invalid("more than one encrypt session"));
            }
        }
        for s in sessions.iter_mut() {
            s.roll_caller_nonce()?;
        }

        // cpHash covers the bytes the TPM receives, after command-parameter encryption.
        let mut parameters = request.parameters.clone();
        if let Some(i) = decrypt_at {
            sessions[i].crypt_command_parameter(
                &mut parameters,
                &entities[i].auth,
                entities[i].authorizes,
            )?;
        }

        // First authorizing session includes the other crypt session's nonceTPM.
        let mut extra_nonce_bytes = Vec::new();
        if entities.first().is_some_and(|e| e.authorizes) {
            if let Some(i) = decrypt_at {
                if i != 0 {
                    extra_nonce_bytes.push(sessions[i].nonce_tpm().as_bytes().to_vec());
                }
            }
            if let Some(i) = encrypt_at {
                if i != 0 && encrypt_at != decrypt_at {
                    extra_nonce_bytes.push(sessions[i].nonce_tpm().as_bytes().to_vec());
                }
            }
        }
        let extra_refs: Vec<&[u8]> = extra_nonce_bytes.iter().map(Vec::as_slice).collect();

        let mut cp_hashes: Vec<(HashingAlgorithm, Vec<u8>)> = Vec::new();
        let mut auth_area = Vec::new();
        for (i, s) in sessions.iter_mut().enumerate() {
            let entity = &entities[i];
            let cp = if s.uses_hmac(entity.policy) {
                let alg = s.auth_hash();
                if !cp_hashes.iter().any(|(a, _)| *a == alg) {
                    cp_hashes.push((alg, self.cp_hash_of(alg, request, &parameters)?));
                }
                cp_hashes
                    .iter()
                    .find(|(a, _)| *a == alg)
                    .map(|(_, d)| d.as_slice())
            } else {
                None
            };
            let extra: &[&[u8]] = if i == 0 { &extra_refs } else { &[] };
            s.encode_command_auth(
                entity.policy,
                cp,
                &entity.auth,
                entity.name.as_ref(),
                &mut auth_area,
                extra,
            )?;
        }

        let mut body = Vec::with_capacity(request.parameters.len() + auth_area.len() + 32);
        for (h, _) in &request.handles {
            body.extend_from_slice(&h.to_be_bytes());
        }
        if n_sessions > 0 {
            body.extend_from_slice(&(auth_area.len() as u32).to_be_bytes());
            body.extend_from_slice(&auth_area);
        }
        body.extend_from_slice(&parameters);
        let size =
            u32::try_from(body.len() + 10).map_err(|_| Error::invalid("command too large"))?;
        let tag = if n_sessions > 0 {
            TPM_ST_SESSIONS
        } else {
            TPM_ST_NO_SESSIONS
        };
        let mut command = Header {
            tag,
            size,
            code: request.code,
        }
        .to_bytes()
        .to_vec();
        command.extend_from_slice(&body);

        let (header, resp) = self.submit(cc, &command)?;

        let response_error = |created_handle, reason| Error::ResponseUnverified {
            command: cc,
            created_handle,
            reason,
        };
        let mut r = Reader::new(&resp[10..]);
        let mut handles = Vec::with_capacity(request.response_handles);
        for _ in 0..request.response_handles {
            let h = r
                .u32()
                .map_err(|_| response_error(None, "response handle missing"))?;
            handles.push(h);
        }
        let candidate = if request.creates {
            handles.first().copied()
        } else {
            None
        };
        let unverified = |reason| response_error(candidate, reason);
        let (mut parameters, auths) = if n_sessions > 0 {
            if header.tag != TPM_ST_SESSIONS {
                return Err(unverified("response tag does not match command"));
            }
            let parse = |r: &mut Reader<'_>| -> Result<ParsedSessionResponse> {
                let psize = r.u32()? as usize;
                let params = r.bytes(psize)?.to_vec();
                let mut auths = Vec::with_capacity(n_sessions);
                for _ in 0..n_sessions {
                    let nonce: Nonce = crate::types::marshal::Decode::decode(r)?;
                    let attrs = r.u8()?;
                    let hmac = r.sized()?.to_vec();
                    auths.push((nonce, attrs, hmac));
                }
                r.finish()?;
                Ok((params, auths))
            };
            parse(&mut r).map_err(|_| unverified("malformed response authorization area"))?
        } else {
            if header.tag != TPM_ST_NO_SESSIONS {
                return Err(unverified("response tag does not match command"));
            }
            (r.rest().to_vec(), Vec::new())
        };

        for ((s, entity), (nonce, attrs, hmac)) in sessions.iter().zip(&entities).zip(&auths) {
            if s.is_password() {
                continue;
            }
            if s.uses_hmac(entity.policy) {
                // rpHash is over the response parameters as transmitted (still encrypted).
                let rp = kdf::digest(
                    s.auth_hash(),
                    &[
                        &0u32.to_be_bytes(),
                        &request.code.to_be_bytes(),
                        &parameters,
                    ],
                )?;
                // HierarchyChangeAuth / NV_ChangeAuth: the new authValue is only
                // for the session that authorized that entity.
                let auth = if entity.authorizes {
                    request.response_auth.as_ref().unwrap_or(&entity.auth)
                } else {
                    &entity.auth
                };
                let expect = s.response_hmac_at(nonce, &rp, *attrs, auth, entity.name.as_ref())?;
                if !kdf::ct_eq(&expect, hmac) {
                    return Err(unverified("response HMAC (rpHash) mismatch"));
                }
            }
            let continues =
                |attrs: SessionAttributes| attrs.contains(SessionAttributes::CONTINUE_SESSION);
            if continues(s.attributes()) != continues(SessionAttributes::from_bits(*attrs)) {
                return Err(unverified(
                    "response continueSession does not match command",
                ));
            }
        }
        for ((s, entity), (nonce, _, _)) in sessions.iter_mut().zip(&entities).zip(&auths) {
            if s.is_password() {
                continue;
            }
            s.set_nonce_tpm(nonce.clone());
            if entity.policy != PolicyAuth::None {
                self.policy_auth.remove(&s.raw_handle());
            }
        }
        let decryption = if let Some(i) = encrypt_at {
            sessions[i].crypt_response_parameter(
                &mut parameters,
                &entities[i].auth,
                entities[i].authorizes,
            )
        } else {
            Ok(())
        };
        for (session, (_, attrs, _)) in sessions.iter_mut().zip(&auths) {
            if !session.is_password()
                && !SessionAttributes::from_bits(*attrs)
                    .contains(SessionAttributes::CONTINUE_SESSION)
            {
                self.untrack(session.raw_handle());
                session.close();
            }
        }
        decryption.map_err(|_| unverified("cannot decrypt response parameter"))?;
        Ok(ResponseBody::new(cc, handles, request.creates, parameters))
    }

    /// Transmit with bounded warning retry; returns the success header and bytes.
    fn submit(&mut self, cc: CommandCode, command: &[u8]) -> Result<(Header, Vec<u8>)> {
        let mut attempt = 1;
        loop {
            let resp = self.tcti.transmit(command).map_err(|e| {
                let err = Error::from(e);
                match err {
                    Error::OutcomeUnknown {
                        command: None,
                        source,
                        reason,
                    } => Error::OutcomeUnknown {
                        command: Some(cc),
                        source,
                        reason,
                    },
                    other => other,
                }
            })?;
            let header = Header::parse(&resp).ok_or(Error::OutcomeUnknown {
                command: Some(cc),
                source: None,
                reason: "response shorter than header",
            })?;
            if header.size as usize != resp.len() {
                return Err(Error::OutcomeUnknown {
                    command: Some(cc),
                    source: None,
                    reason: "response size field does not match bytes received",
                });
            }
            let rc = ResponseCode::from_raw(header.code);
            let retry = rc == ResponseCode::RETRY
                || rc == ResponseCode::YIELDED
                || rc == ResponseCode::TESTING;
            if retry && attempt < MAX_SUBMISSIONS {
                std::thread::sleep(RETRY_BACKOFF * attempt);
                attempt += 1;
                continue;
            }
            if !rc.is_success() {
                return Err(Error::Tpm { rc, command: cc });
            }
            return Ok((header, resp));
        }
    }

    /// Record a handle created by a command with its Name and authValue.
    pub(crate) fn track(&mut self, handle: u32, name: Option<Name>, auth: Option<Auth>) {
        let e = self.handles.register(handle, false);
        if name.is_some() {
            e.name = name;
        }
        if let Some(a) = auth {
            e.auth = a.stripped();
        }
    }

    /// Take ownership after the command has validated its complete response.
    pub(crate) fn track_created(
        &mut self,
        response: &ResponseBody,
        expected_types: &[u8],
        name: Option<Name>,
        auth: Option<Auth>,
    ) -> Result<u32> {
        let handle = response.handle(0);
        response.ensure(
            expected_types.contains(&((handle >> 24) as u8)),
            "unexpected created handle type",
        )?;
        self.handles.register(handle, true);
        self.track(handle, name, auth);
        Ok(handle)
    }

    pub(crate) fn untrack(&mut self, handle: u32) {
        self.handles.remove(handle);
        self.policy_auth.remove(&handle);
    }
}

impl<T: Tcti> Drop for Context<T> {
    fn drop(&mut self) {
        self.sessions = Default::default();
        self.dry_run = None;
        for h in self.handles.owned() {
            // TPM_RC_HANDLE (already flushed / reclaimed by a resource manager)
            // and other failures are ignored: there is no caller to report to.
            let _ = self.execute(CommandRequest::new(TPM_CC_FLUSH_CONTEXT).handle(h));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::structures::{Auth, PublicBuilder};
    use crate::command::tpmi::{EccCurve, HashingAlgorithm};
    use crate::tcti::Tcti;

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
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
    fn auth_name_close_and_cp_hash() {
        let public = PublicBuilder::ecc_storage(EccCurve::NistP256).unwrap();
        let primary =
            crate::tcti::mock::responses::create_primary_sessions(0x8000_0001, &public).unwrap();
        let rp = crate::tcti::mock::responses::read_public(&public).unwrap();
        let flush = crate::tcti::mock::responses::success_empty();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![primary, rp, flush.clone(), flush],
            i: 0,
        });

        // Permanent / PCR handles have computed names without a TPM round-trip.
        let owner = ctx.tr_get_name(0x4000_0001).unwrap();
        assert!(!owner.as_bytes().is_empty());

        let created = ctx
            .create_primary(
                crate::command::tpmi::Hierarchy::Owner,
                crate::command::structures::SensitiveCreate::default(),
                public.clone(),
                crate::command::structures::Data::default(),
                crate::command::structures::PcrSelectionList::default(),
            )
            .unwrap();
        ctx.tr_set_auth(
            created.object_handle,
            Auth::try_from(b"pw".to_vec()).unwrap(),
        )
        .unwrap();
        assert_eq!(ctx.auth_of(created.object_handle.value()).as_bytes(), b"pw");

        let resolved = ctx
            .tr_from_tpm_public(created.object_handle.value())
            .unwrap();
        assert_eq!(resolved.value(), created.object_handle.value());

        let digest = ctx
            .cp_hash(HashingAlgorithm::Sha256, |c| {
                c.read_public(created.object_handle)
            })
            .unwrap();
        assert_eq!(digest.as_bytes().len(), 32);

        let flushed = ctx
            .execute_with_temporary_object(created.object_handle, |_c, h| {
                assert_eq!(h.value(), created.object_handle.value());
                Ok(7u8)
            })
            .unwrap();
        assert_eq!(flushed, 7);

        // Object was flushed; close any leftover tracking.
        ctx.tr_close(created.object_handle);
        assert!(ctx.name_of(created.object_handle.value()).is_err());
        assert!(ctx
            .cp_hash(HashingAlgorithm::Sha256, |_| Ok::<(), Error>(()))
            .is_err());
    }

    #[test]
    fn execute_with_sessions_restores_slots() {
        let mut session = AuthSession::password();
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![],
            i: 0,
        });
        let v = ctx.execute_with_session(Some(&mut session), |c| {
            assert!(c.sessions[0].is_some());
            42
        });
        assert_eq!(v, 42);
        assert!(ctx.sessions[0].is_none());
        assert!(session.is_password());
    }

    fn hmac_session(symmetric: SymmetricDefinition, decrypt: bool) -> AuthSession {
        let mut session = AuthSession::started(
            crate::command::tpmi::SessionType::Hmac,
            0x0200_0001,
            HashingAlgorithm::Sha256,
            symmetric,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            zeroize::Zeroizing::new(vec![9u8; 32]),
            None,
        );
        let mut attrs = SessionAttributes::CONTINUE_SESSION;
        if decrypt {
            attrs = attrs | SessionAttributes::DECRYPT;
        }
        session.set_attributes(attrs);
        session
    }

    fn hmac_parameters(buffer: &crate::command::structures::MaxBuffer) -> Vec<u8> {
        use crate::types::marshal::Encode;
        let mut parameters = Vec::new();
        buffer.encode(&mut parameters);
        HashingAlgorithm::Sha256.encode(&mut parameters);
        parameters
    }

    fn hmac_cp(name: &Name, parameters: &[u8]) -> Vec<u8> {
        kdf::digest(
            HashingAlgorithm::Sha256,
            &[
                &crate::command::constants::TPM_CC_HMAC.to_be_bytes(),
                name.as_bytes(),
                parameters,
            ],
        )
        .unwrap()
    }

    #[test]
    fn cp_hash_uses_encrypted_parameter_when_decrypt_session_is_active() {
        use crate::command::handles::KeyHandle;
        use crate::command::structures::MaxBuffer;

        let name = Name::try_from(vec![0x00, 0x0b, 0xab]).unwrap();
        let auth = Auth::try_from(b"pw".to_vec()).unwrap();
        let buffer = MaxBuffer::try_from(vec![1, 2, 3, 4]).unwrap();
        let plain = hmac_parameters(&buffer);
        let mut encrypted = plain.clone();
        let mut value = vec![9u8; 32];
        value.extend_from_slice(auth.as_bytes());
        crate::command::crypto::param::crypt_first_parameter(
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
            &value,
            &[1u8; 32],
            &[2u8; 32],
            &mut encrypted,
            false,
        )
        .unwrap();
        assert_ne!(plain, encrypted);

        let mut session = hmac_session(SymmetricDefinition::AES_128_CFB, true);
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![],
            i: 0,
        });
        ctx.track(0x8000_0001, Some(name.clone()), Some(auth));
        let digest = ctx
            .execute_with_session(Some(&mut session), |ctx| {
                ctx.cp_hash(HashingAlgorithm::Sha256, |c| {
                    c.hmac(
                        KeyHandle::from_tpm(0x8000_0001),
                        buffer.clone(),
                        HashingAlgorithm::Sha256,
                    )
                })
            })
            .unwrap();
        assert_eq!(digest.as_bytes(), hmac_cp(&name, &encrypted));
        assert_ne!(digest.as_bytes(), hmac_cp(&name, &plain).as_slice());
    }

    #[test]
    fn cp_hash_keeps_plaintext_when_symmetric_is_null() {
        use crate::command::handles::KeyHandle;
        use crate::command::structures::MaxBuffer;

        let name = Name::try_from(vec![0x00, 0x0b, 0xac]).unwrap();
        let buffer = MaxBuffer::try_from(vec![1, 2, 3, 4]).unwrap();
        let plain = hmac_parameters(&buffer);
        let mut session = hmac_session(SymmetricDefinition::Null, true);
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![],
            i: 0,
        });
        ctx.track(0x8000_0001, Some(name.clone()), None);
        let digest = ctx
            .execute_with_session(Some(&mut session), |ctx| {
                ctx.cp_hash(HashingAlgorithm::Sha256, |c| {
                    c.hmac(
                        KeyHandle::from_tpm(0x8000_0001),
                        buffer.clone(),
                        HashingAlgorithm::Sha256,
                    )
                })
            })
            .unwrap();
        assert_eq!(digest.as_bytes(), hmac_cp(&name, &plain));
    }

    fn started_hmac(handle: u32, key: &[u8], attributes: SessionAttributes) -> AuthSession {
        let mut session = AuthSession::started(
            crate::command::tpmi::SessionType::Hmac,
            handle,
            HashingAlgorithm::Sha256,
            SymmetricDefinition::Null,
            Nonce::try_from(vec![1u8; 32]).unwrap(),
            Nonce::try_from(vec![2u8; 32]).unwrap(),
            zeroize::Zeroizing::new(key.to_vec()),
            None,
        );
        session.set_attributes(attributes);
        session
    }

    fn caller_nonces(command: &[u8], n: usize) -> Vec<Vec<u8>> {
        let mut i = 18usize;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            i += 4;
            let len = u16::from_be_bytes(command[i..i + 2].try_into().expect("nonceCaller size"))
                as usize;
            i += 2;
            out.push(command[i..i + len].to_vec());
            i += len;
            i += 1;
            let hmac = u16::from_be_bytes(command[i..i + 2].try_into().expect("command hmac size"))
                as usize;
            i += 2 + hmac;
        }
        out
    }

    struct ChangeAuthReply {
        keys: Vec<Vec<u8>>,
        response_attributes: u8,
    }

    impl Tcti for ChangeAuthReply {
        fn transmit(&mut self, command: &[u8]) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            use crate::types::marshal::Encode;
            if command[6..10] == TPM_CC_FLUSH_CONTEXT.to_be_bytes() {
                assert_eq!(command, b"\x80\x01\0\0\0\x0e\0\0\x01\x65\x80\0\0\x01");
                return Ok(crate::tcti::mock::responses::success_empty());
            }
            let nonces = caller_nonces(command, self.keys.len());
            let rp = kdf::digest(
                HashingAlgorithm::Sha256,
                &[
                    &0u32.to_be_bytes(),
                    &crate::command::constants::TPM_CC_HIERARCHY_CHANGE_AUTH.to_be_bytes(),
                    &[],
                ],
            )
            .expect("rpHash");
            let nonce_tpm = [6u8; 32];
            let mut body = Vec::new();
            body.extend_from_slice(&0u32.to_be_bytes());
            for (key, caller) in self.keys.iter().zip(&nonces) {
                let mac = kdf::mac(
                    crate::command::sessions::MacAlgorithm::Hmac(HashingAlgorithm::Sha256),
                    key,
                    &[
                        &rp,
                        &nonce_tpm,
                        caller.as_slice(),
                        &[self.response_attributes],
                    ],
                )
                .expect("response hmac");
                Nonce::try_from(nonce_tpm.to_vec())
                    .unwrap()
                    .encode(&mut body);
                body.push(self.response_attributes);
                (mac.len() as u16).encode(&mut body);
                body.extend_from_slice(&mac);
            }
            let size = (10 + body.len()) as u32;
            let mut out = Vec::new();
            out.extend_from_slice(&crate::command::types::TPM_ST_SESSIONS.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend(body);
            Ok(out)
        }
    }

    fn change_auth_case(extra: bool, authorizer_new: bool, extra_new: bool) -> Result<()> {
        let new_auth = b"new-auth".as_slice();
        let old_auth = b"old-auth".as_slice();
        let mut key0 = vec![9u8; 32];
        key0.extend_from_slice(if authorizer_new { new_auth } else { old_auth });
        let mut keys = vec![key0];
        let mut authorizer =
            started_hmac(0x0200_0001, &[9u8; 32], SessionAttributes::CONTINUE_SESSION);
        let mut audit = started_hmac(
            0x0200_0002,
            &[8u8; 32],
            SessionAttributes::CONTINUE_SESSION | SessionAttributes::AUDIT,
        );
        if extra {
            let mut key1 = vec![8u8; 32];
            if extra_new {
                key1.extend_from_slice(new_auth);
            }
            keys.push(key1);
        }
        let mut ctx = Context::with_tcti(ChangeAuthReply {
            keys,
            response_attributes: 0x01,
        });
        ctx.tr_set_auth(
            crate::command::tpmi::AuthHandle::Owner.value(),
            Auth::try_from(old_auth.to_vec()).unwrap(),
        )?;
        let new_auth = Auth::try_from(new_auth.to_vec()).unwrap();
        if extra {
            ctx.execute_with_sessions((Some(&mut authorizer), Some(&mut audit), None), |ctx| {
                ctx.hierarchy_change_auth(crate::command::tpmi::AuthHandle::Owner, new_auth.clone())
            })
        } else {
            let _ = audit;
            ctx.execute_with_session(Some(&mut authorizer), |ctx| {
                ctx.hierarchy_change_auth(crate::command::tpmi::AuthHandle::Owner, new_auth.clone())
            })
        }
    }

    #[test]
    fn change_auth_response_hmac_is_only_for_the_authorizing_session() {
        assert!(change_auth_case(false, true, false).is_ok());
        let err = change_auth_case(false, false, false).unwrap_err();
        assert!(err.to_string().contains("response HMAC"), "{err}");
        assert!(change_auth_case(true, true, false).is_ok());
        let err = change_auth_case(true, true, true).unwrap_err();
        assert!(err.to_string().contains("response HMAC"), "{err}");
    }

    #[test]
    fn final_response_closes_session_and_invalidates_its_clones() {
        use crate::command::tpmi::AuthHandle;

        let handle = 0x0200_0001;
        let key = [9u8; 32];
        let mut session = started_hmac(handle, &key, SessionAttributes::from_bits(0));
        let mut clone = session.clone();
        let mut ctx = Context::with_tcti(ChangeAuthReply {
            keys: vec![key.to_vec()],
            response_attributes: 0,
        });
        ctx.handles.register(handle, true);
        let object = ObjectHandle::from(0x8000_0001);
        ctx.handles.register(object.value(), true);
        let command = |ctx: &mut Context<ChangeAuthReply>| {
            ctx.hierarchy_change_auth(AuthHandle::Owner, Auth::default())
        };

        ctx.execute_with_session(Some(&mut session), |ctx| {
            ctx.execute_with_temporary_object(object, |ctx, _| command(ctx))
        })
        .unwrap();
        assert_eq!(session.handle(), None);
        assert_eq!(clone.handle(), None);
        assert!(ctx.handles.owned().is_empty());
        assert!(matches!(
            ctx.execute_with_session(Some(&mut clone), command),
            Err(Error::InvalidInput { .. })
        ));
    }

    #[test]
    fn policy_continuation_mismatch_preserves_session_state() {
        use crate::command::tpmi::{AuthHandle, SessionType};
        use crate::tcti::mock::responses::{success_empty, wire};

        let handle = 0x0300_0001;
        let nonce_tpm = Nonce::try_from(vec![2; 32]).unwrap();
        for (sent, received) in [(1, 0), (0, 1)] {
            let mut session = AuthSession::started(
                SessionType::Policy,
                handle,
                HashingAlgorithm::Sha256,
                SymmetricDefinition::Null,
                Nonce::default(),
                nonce_tpm.clone(),
                zeroize::Zeroizing::new(Vec::new()),
                None,
            );
            session.set_attributes(SessionAttributes::from_bits(sent));
            let mut response = wire::response(&[], 1);
            let attributes = response.len() - 3;
            response[attributes] = received;
            let mut ctx = Context::with_tcti(MockTcti {
                responses: vec![response, success_empty()],
                i: 0,
            });
            ctx.handles.register(handle, true);
            let result = ctx.execute_with_session(Some(&mut session), |ctx| {
                ctx.hierarchy_change_auth(AuthHandle::Owner, Auth::default())
            });
            assert!(matches!(
                result,
                Err(Error::ResponseUnverified {
                    reason: "response continueSession does not match command",
                    ..
                })
            ));
            assert_eq!(session.handle().unwrap().value(), handle);
            assert_eq!(session.nonce_tpm(), &nonce_tpm);
            assert!(ctx.handles.owned().contains(&handle));
        }
    }
}
