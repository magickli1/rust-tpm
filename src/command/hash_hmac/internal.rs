//! Hash / HMAC sequence helpers.

use crate::command::context::Context;
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::Auth;
use crate::tcti::Tcti;

use super::SequenceStartResponse;

impl<T: Tcti> Context<T> {
    pub(crate) fn sequence_started(
        &mut self,
        handle: u32,
        auth: Auth,
    ) -> Result<SequenceStartResponse> {
        self.track(handle, None, Some(auth));
        Ok(SequenceStartResponse {
            sequence_handle: ObjectHandle::from(handle),
        })
    }
}
