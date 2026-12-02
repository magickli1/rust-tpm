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

impl TryFrom<ObjectHandle> for KeyHandle {
    type Error = crate::types::Error;

    fn try_from(handle: ObjectHandle) -> Result<Self, Self::Error> {
        Self::new(handle.value())
    }
}

impl From<PolicySession> for SessionHandle {
    fn from(p: PolicySession) -> Self {
        Self::from_tpm(p.value())
    }
}
