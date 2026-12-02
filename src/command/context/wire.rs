//! TPM command and response framing for the Context executor.

use crate::command::constants::CommandCode;
use crate::command::error::{Error, Result};
use crate::command::structures::Auth;
use crate::types::marshal::{decode_sized, encode_sized, Decode, Encode, Reader};

/// Command code, handles, parameters, and expected response layout.
pub(crate) struct CommandRequest {
    pub code: u32,
    /// `(handle, requires authorization)` in Part 3 order.
    pub handles: Vec<(u32, bool)>,
    pub parameters: Vec<u8>,
    pub response_handles: usize,
    /// Response handles are new objects owned (flushed) by this Context.
    pub creates: bool,
    /// New authValue for the response HMAC of the session that authorized the
    /// entity whose auth changed (`HierarchyChangeAuth` / `NV_ChangeAuth`).
    pub response_auth: Option<Auth>,
}

impl CommandRequest {
    pub fn new(code: u32) -> Self {
        Self {
            code,
            handles: Vec::new(),
            parameters: Vec::new(),
            response_handles: 0,
            creates: false,
            response_auth: None,
        }
    }

    /// Handle without authorization.
    pub fn handle(mut self, handle: impl Into<u32>) -> Self {
        self.handles.push((handle.into(), false));
        self
    }

    /// Handle with an authorization role (`@` in Part 3).
    pub fn auth_handle(mut self, handle: impl Into<u32>) -> Self {
        self.handles.push((handle.into(), true));
        self
    }

    /// Append a parameter in its own wire form.
    pub fn param<E: Encode + ?Sized>(mut self, value: &E) -> Self {
        value.encode(&mut self.parameters);
        self
    }

    /// Append a TPM2B-merged structure in its sized form.
    pub fn param_sized<E: Encode + ?Sized>(mut self, value: &E) -> Self {
        encode_sized(value, &mut self.parameters);
        self
    }

    /// Expect `n` response handles.
    pub fn response_handles(mut self, n: usize) -> Self {
        self.response_handles = n;
        self
    }

    /// Expect one response handle naming a new Context-owned object/session.
    pub fn creates_handle(mut self) -> Self {
        self.response_handles = 1;
        self.creates = true;
        self
    }

    pub fn response_auth(mut self, auth: Auth) -> Self {
        self.response_auth = Some(auth);
        self
    }

    #[allow(dead_code, reason = "used when validating session handle slots")]
    pub fn auth_count(&self) -> usize {
        self.handles.iter().filter(|(_, a)| *a).count()
    }
}

/// Fixed 10-byte header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub tag: u16,
    pub size: u32,
    pub code: u32,
}

impl Header {
    pub fn to_bytes(self) -> [u8; 10] {
        let mut out = [0u8; 10];
        out[0..2].copy_from_slice(&self.tag.to_be_bytes());
        out[2..6].copy_from_slice(&self.size.to_be_bytes());
        out[6..10].copy_from_slice(&self.code.to_be_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 10 {
            return None;
        }
        Some(Self {
            tag: u16::from_be_bytes([bytes[0], bytes[1]]),
            size: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            code: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
        })
    }
}

/// Verified response parameters.
pub(crate) struct ResponseBody {
    command: CommandCode,
    handles: Vec<u32>,
    created: bool,
    parameters: Vec<u8>,
    pos: usize,
}

impl ResponseBody {
    pub fn new(
        command: CommandCode,
        handles: Vec<u32>,
        created: bool,
        parameters: Vec<u8>,
    ) -> Self {
        Self {
            command,
            handles,
            created,
            parameters,
            pos: 0,
        }
    }

    pub fn handle(&self, i: usize) -> u32 {
        self.handles[i]
    }

    pub(in crate::command) fn unverified(&self, reason: &'static str) -> Error {
        Error::ResponseUnverified {
            command: self.command,
            created_handle: if self.created {
                self.handles.first().copied()
            } else {
                None
            },
            reason,
        }
    }

    fn map(&self, e: Error) -> Error {
        match e {
            Error::InvalidInput { reason } => self.unverified(reason),
            other => other,
        }
    }

    /// Read with a custom decoder (lists, unions without a type).
    pub fn read_with<T>(&mut self, f: impl FnOnce(&mut Reader<'_>) -> Result<T>) -> Result<T> {
        let mut r = Reader::new(&self.parameters[self.pos..]);
        let out = f(&mut r);
        let used = r.position();
        match out {
            Ok(v) => {
                self.pos += used;
                Ok(v)
            }
            Err(e) => Err(self.map(e)),
        }
    }

    /// Read one parameter in its own wire form.
    pub fn read<T: Decode>(&mut self) -> Result<T> {
        self.read_with(|r| T::decode(r).map_err(crate::command::error::Error::from))
    }

    /// Read a TPM2B-merged structure in its sized form.
    pub fn read_sized<T: Decode>(&mut self) -> Result<T> {
        self.read_with(|r| decode_sized(r).map_err(crate::command::error::Error::from))
    }

    /// `ResponseUnverified` unless `cond` holds (cross-field consistency checks).
    pub fn ensure(&self, cond: bool, reason: &'static str) -> Result<()> {
        if cond {
            Ok(())
        } else {
            Err(self.unverified(reason))
        }
    }

    /// Require that all parameters were consumed.
    pub fn finish(&self) -> Result<()> {
        if self.pos != self.parameters.len() {
            return Err(self.unverified("trailing bytes in response parameters"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::constants::TPM_CC_STARTUP;

    #[test]
    fn header_round_trip() {
        let h = Header {
            tag: 0x8001,
            size: 12,
            code: TPM_CC_STARTUP,
        };
        assert_eq!(Header::parse(&h.to_bytes()), Some(h));
        assert_eq!(Header::parse(&[0; 9]), None);
    }

    #[test]
    fn command_request_records_handles_and_parameters() {
        let f = CommandRequest::new(1)
            .auth_handle(0x4000_0001u32)
            .handle(0x8000_0000u32)
            .param(&7u16)
            .param_sized(&9u8)
            .creates_handle()
            .response_auth(Auth::default());
        assert_eq!(f.auth_count(), 1);
        assert_eq!(f.parameters, [0, 7, 0, 1, 9]);
        assert_eq!(f.response_handles, 1);
        assert!(f.creates && f.response_auth.is_some());
        assert_eq!(
            CommandRequest::new(1).response_handles(2).response_handles,
            2
        );
    }

    #[test]
    fn response_body_reads_and_maps_errors() {
        let cc = CommandCode::from(TPM_CC_STARTUP);
        let mut b = ResponseBody::new(cc, vec![0x8000_0001], true, vec![0, 1, 0, 1, 5, 9]);
        assert_eq!(b.handle(0), 0x8000_0001);
        assert_eq!(b.read::<u16>().unwrap(), 1);
        assert_eq!(b.read_sized::<u8>().unwrap(), 5);
        let err = b.finish().unwrap_err();
        assert!(matches!(
            err,
            Error::ResponseUnverified {
                created_handle: Some(0x8000_0001),
                ..
            }
        ));
        let err = b.read::<u32>().unwrap_err();
        assert!(matches!(err, Error::ResponseUnverified { .. }));
        assert_eq!(b.read::<u8>().unwrap(), 9);
        b.finish().unwrap();
        let b = ResponseBody::new(cc, vec![0x8000_0001], false, vec![1]);
        assert!(matches!(
            b.finish().unwrap_err(),
            Error::ResponseUnverified {
                created_handle: None,
                ..
            }
        ));
    }
}
