use super::{KeyHandle, ObjectHandle, Persistent, PolicySession, SessionHandle};

impl From<u32> for ObjectHandle {
    fn from(raw: u32) -> Self {
        Self::from_tpm(raw)
    }
}

impl From<Persistent> for KeyHandle {
    fn from(p: Persistent) -> Self {
        Self::from_tpm(p.value())
    }
}

impl From<ObjectHandle> for KeyHandle {
    fn from(h: ObjectHandle) -> Self {
        Self::from_tpm(h.value())
    }
}

impl From<PolicySession> for SessionHandle {
    fn from(p: PolicySession) -> Self {
        Self::from_tpm(p.value())
    }
}
