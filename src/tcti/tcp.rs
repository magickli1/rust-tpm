//! TCP helpers for simulator backends (`tcti-swtpm` / `tcti-mssim` style sockets).
//!
//! TPM command bytes on the swtpm command port match [`crate::tcti::frame`] (same as
//! `tcti-device` / `socket_xmit_buf` with no length prefix). mssim uses its own
//! `MS_SIM_*` envelope on the command socket; only the response tail reuses a BE
//! `u32` length prefix (see `tcti-mssim.c`).

#[cfg(any(feature = "mssim", test))]
use std::io::Read;
#[cfg(test)]
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::tcti::error::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Connect to `host:port` with connect and I/O timeouts.
pub(crate) fn connect(addr: &str) -> Result<TcpStream> {
    let mut last = None;
    for a in addr
        .to_socket_addrs()
        .map_err(|source| Error::Tcti { source })?
    {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|source| Error::Tcti { source })?;
                stream
                    .set_read_timeout(Some(IO_TIMEOUT))
                    .map_err(|source| Error::Tcti { source })?;
                stream
                    .set_write_timeout(Some(IO_TIMEOUT))
                    .map_err(|source| Error::Tcti { source })?;
                return Ok(stream);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(Error::Tcti {
        source: last.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no socket address")
        }),
    })
}

/// BE `u32` length + TPM response body (mssim command socket response phase).
#[cfg(any(feature = "mssim", test))]
pub(crate) fn read_be_u32_tpm_frame(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .map_err(|e| Error::OutcomeUnknown {
            source: Some(e),
            reason: "short read of mssim response length",
        })?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < 10 {
        return Err(Error::OutcomeUnknown {
            source: None,
            reason: "mssim TPM response shorter than header",
        });
    }
    if len > crate::tcti::frame::MAX_TPM_RESPONSE {
        return Err(Error::OutcomeUnknown {
            source: None,
            reason: "mssim TPM response size field exceeds limit",
        });
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| Error::OutcomeUnknown {
        source: Some(e),
        reason: "short read of mssim TPM response",
    })?;
    Ok(body)
}

#[cfg(test)]
pub(crate) fn write_be_u32_tpm_frame(w: &mut impl Write, body: &[u8]) -> Result<()> {
    if body.is_empty() {
        return Err(Error::InvalidInput {
            reason: "empty TPM command",
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| Error::InvalidInput {
        reason: "command too large",
    })?;
    w.write_all(&len.to_be_bytes())
        .map_err(|source| Error::Tcti { source })?;
    w.write_all(body).map_err(|source| Error::Tcti { source })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn be_u32_frame_roundtrip() {
        let cmd = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0, 0, 0, 0];
        let mut buf = Vec::new();
        write_be_u32_tpm_frame(&mut buf, &cmd).unwrap();
        let mut c = Cursor::new(buf);
        let out = read_be_u32_tpm_frame(&mut c).unwrap();
        assert_eq!(out, cmd);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn connect_rejects_unreachable_port() {
        assert!(connect("127.0.0.1:1").is_err());
    }

    #[test]
    fn frame_errors() {
        assert!(write_be_u32_tpm_frame(&mut Vec::new(), &[]).is_err());
        let short = Cursor::new(vec![0, 0, 0, 5, 1, 2, 3, 4, 5]);
        assert!(read_be_u32_tpm_frame(&mut short.clone()).is_err());
        let truncated = Cursor::new(vec![0, 0, 0, 10, 1, 2]);
        assert!(read_be_u32_tpm_frame(&mut truncated.clone()).is_err());
        // Empty length prefix body (read ok length then short).
        let empty_hdr = Cursor::new(vec![0, 0, 0, 0]);
        assert!(read_be_u32_tpm_frame(&mut empty_hdr.clone()).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn connect_success_local_listener() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let stream = connect(&addr.to_string()).expect("connect");
        drop(stream);
        accept.join().expect("accept thread");
    }
}
