//! swtpm backend — software TPM simulator over TCP.
//!
//! Each `transmit` opens the command socket, sends the TPM command buffer
//! (`socket_xmit_buf`), reads the response via [`crate::tcti::frame`], then closes.

use crate::tcti::error::{Error, Result};
use crate::tcti::frame;
use crate::tcti::tcp;
use crate::tcti::Tcti;

/// Connect-per-command TCP transport for swtpm's `-p` command port.
#[derive(Debug, Clone)]
pub struct SwtpmTcti {
    host: String,
    port: u16,
}

impl SwtpmTcti {
    /// Target `host` and command `port`. The control channel is `port + 1` and is not used here.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Parse `host:port` (IPv4 / hostname).
    pub fn from_addr(addr: &str) -> Result<Self> {
        let (host, port_s) = addr.rsplit_once(':').ok_or(Error::InvalidInput {
            reason: "swtpm address must be host:port",
        })?;
        let port: u16 = port_s.parse().map_err(|_| Error::InvalidInput {
            reason: "invalid swtpm port",
        })?;
        Ok(Self::new(host, port))
    }

    fn connect(&self) -> Result<std::net::TcpStream> {
        tcp::connect(&format!("{}:{}", self.host, self.port))
    }
}

impl Tcti for SwtpmTcti {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        if command.len() < 10 {
            return Err(Error::InvalidInput {
                reason: "TPM command shorter than tag+size+code",
            });
        }
        let mut stream = self.connect()?;
        let resp = frame::transmit_raw(&mut stream, command)?;
        // Match tcti-swtpm_receive: close after the response.
        drop(stream);
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_addr_parses_host_port() {
        let t = SwtpmTcti::from_addr("127.0.0.1:2321").unwrap();
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 2321);
    }

    #[test]
    fn from_addr_rejects_bad_input() {
        assert!(SwtpmTcti::from_addr("no-port").is_err());
        assert!(SwtpmTcti::from_addr("host:xyz").is_err());
    }

    #[test]
    fn transmit_rejects_short_command_without_connect() {
        let mut t = SwtpmTcti::new("127.0.0.1", 1);
        let err = t.transmit(&[0u8; 9]).unwrap_err();
        assert!(matches!(err, Error::InvalidInput { .. }));
    }
}
