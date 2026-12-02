//! Hash / HMAC sequence helpers.

use crate::command::constants::TPM_HT_TRANSIENT;
use crate::command::context::{Context, ResponseBody};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::Auth;
use crate::tcti::Tcti;

use super::SequenceStartResponse;

impl<T: Tcti> Context<T> {
    pub(crate) fn sequence_started(
        &mut self,
        response: &ResponseBody,
        auth: Auth,
    ) -> Result<SequenceStartResponse> {
        let handle = self.track_created(response, &[TPM_HT_TRANSIENT], None, Some(auth))?;
        Ok(SequenceStartResponse {
            sequence_handle: ObjectHandle::from(handle),
        })
    }
}
