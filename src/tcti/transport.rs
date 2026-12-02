//! [`Tcti`] — synchronous TPM command transmit/receive transport.

/// Send one TPM command buffer and return the raw response buffer (header+body).
pub trait Tcti {
    /// Transmit `command` and read a complete TPM response.
    fn transmit(&mut self, command: &[u8]) -> crate::tcti::Result<Vec<u8>>;
}

impl<T: Tcti + ?Sized> Tcti for Box<T> {
    fn transmit(&mut self, command: &[u8]) -> crate::tcti::Result<Vec<u8>> {
        (**self).transmit(command)
    }
}
