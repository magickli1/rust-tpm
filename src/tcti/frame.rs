//! TPM command/response read-write over a header-framed byte stream.

#[cfg(any(feature = "device", feature = "swtpm", test))]
use std::io::{Read, Write};

#[cfg(any(feature = "device", feature = "swtpm", test))]
use crate::tcti::error::{Error, Result};

/// Hard cap before a response size field is trusted for allocation.
pub(crate) const MAX_TPM_RESPONSE: usize = 65_536;

/// Validate command length and write the full command bytes.
///
/// Used by `device` / `swtpm` transports (mssim uses the TCP length-prefix path).
#[cfg(any(feature = "device", feature = "swtpm", test))]
pub(crate) fn write_command(w: &mut impl Write, command: &[u8]) -> Result<()> {
    if command.len() < 10 {
        return Err(Error::InvalidInput {
            reason: "TPM command shorter than tag+size+code",
        });
    }
    w.write_all(command).map_err(|e| Error::OutcomeUnknown {
        source: Some(e),
        reason: "write to device failed after send started",
    })
}

/// Read a TPM response: 10-byte header then body sized by the size field.
#[cfg(any(feature = "device", feature = "swtpm", test))]
pub(crate) fn read_response(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut header = [0u8; 10];
    r.read_exact(&mut header)
        .map_err(|e| Error::OutcomeUnknown {
            source: Some(e),
            reason: "short read of TPM response header",
        })?;
    let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if size < 10 {
        return Err(Error::OutcomeUnknown {
            source: None,
            reason: "TPM response size field smaller than header",
        });
    }
    if size > MAX_TPM_RESPONSE {
        return Err(Error::OutcomeUnknown {
            source: None,
            reason: "TPM response size field exceeds limit",
        });
    }
    let mut resp = Vec::with_capacity(size);
    resp.extend_from_slice(&header);
    if size > 10 {
        resp.resize(size, 0);
        r.read_exact(&mut resp[10..])
            .map_err(|e| Error::OutcomeUnknown {
                source: Some(e),
                reason: "short read of TPM response body",
            })?;
    }
    Ok(resp)
}

/// Write `command` then read a TPM response on the same stream.
#[cfg(any(feature = "device", feature = "swtpm", test))]
pub(crate) fn transmit_raw(io: &mut (impl Read + Write), command: &[u8]) -> Result<Vec<u8>> {
    write_command(io, command)?;
    read_response(io)
}

#[cfg(test)]
mod tests {
    use super::{read_response, transmit_raw, write_command};
    use crate::tcti::error::Error;
    use std::io::{Cursor, Read, Write};

    fn ok_hdr_body() -> Vec<u8> {
        let mut v = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00];
        v.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        v
    }

    #[test]
    fn write_rejects_short() {
        let mut c = Cursor::new(Vec::new());
        assert!(matches!(
            write_command(&mut c, &[0u8; 9]),
            Err(Error::InvalidInput { .. })
        ));
    }

    #[test]
    fn roundtrip_header_only() {
        let resp = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00];
        let mut buf = Cursor::new(Vec::new());
        write_command(&mut buf, &[0u8; 10]).unwrap();
        buf.get_mut().extend_from_slice(&resp);
        buf.set_position(10);
        let out = read_response(&mut buf).unwrap();
        assert_eq!(out, resp);
    }

    #[test]
    fn roundtrip_with_body() {
        let resp = ok_hdr_body();
        let cmd = [0u8; 10];
        let mut duplex = Duplex {
            written: Vec::new(),
            to_read: resp.clone(),
            read_pos: 0,
        };
        let out = transmit_raw(&mut duplex, &cmd).unwrap();
        assert_eq!(out, resp);
        assert_eq!(duplex.written, cmd);
    }

    #[test]
    fn read_rejects_oversized_length() {
        let bad = [0x80u8, 0x01, 0x01, 0x00, 0x00, 0x0a, 0, 0, 0, 0];
        let err = read_response(&mut Cursor::new(bad)).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown { reason, .. } if reason.contains("exceeds")));
    }

    #[test]
    fn read_rejects_size_lt_10() {
        let bad = [0x80u8, 0x01, 0x00, 0x00, 0x00, 0x09, 0, 0, 0, 0];
        let err = read_response(&mut Cursor::new(bad)).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown { reason, .. } if reason.contains("smaller")));
    }

    #[test]
    fn read_short_header() {
        let err = read_response(&mut Cursor::new([0u8; 5])).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown { .. }));
    }

    #[test]
    fn read_short_body() {
        let mut bad = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0e, 0, 0, 0, 0];
        bad.extend_from_slice(&[1, 2]); // need 4 more
        let err = read_response(&mut Cursor::new(bad)).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown { reason, .. } if reason.contains("body")));
    }

    struct Duplex {
        written: Vec<u8>,
        to_read: Vec<u8>,
        read_pos: usize,
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read_pos >= self.to_read.len() {
                return Ok(0);
            }
            let n = (self.to_read.len() - self.read_pos).min(buf.len());
            buf[..n].copy_from_slice(&self.to_read[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            Ok(n)
        }
    }
}
