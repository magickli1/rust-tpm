//! mssim backend — IBM / Microsoft reference simulator over TCP.
//!
//! Protocol:
//! - platform socket (`port + 1`): `MS_SIM_*` UINT32 commands
//! - command socket (`port`): `MS_SIM_TPM_SEND_COMMAND` + locality + size + TPM frame;
//!   response is BE length + TPM bytes + 4 zero bytes

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::tcti::error::{Error, Result};
use crate::tcti::tcp;
use crate::tcti::Tcti;

/// `MS_SIM_POWER_ON`
pub const MS_SIM_POWER_ON: u32 = 1;
/// `MS_SIM_TPM_SEND_COMMAND`
pub const MS_SIM_TPM_SEND_COMMAND: u32 = 8;
/// `MS_SIM_NV_ON`
pub const MS_SIM_NV_ON: u32 = 11;
/// `TPM_SESSION_END`
pub const TPM_SESSION_END: u32 = 20;

/// Persistent mssim command + platform sockets.
#[derive(Debug)]
pub struct MssimTcti {
    tpm: TcpStream,
    platform: TcpStream,
    locality: u8,
}

impl MssimTcti {
    /// Connect to `host` command `port` and platform `port + 1`.
    pub fn connect(host: &str, command_port: u16) -> Result<Self> {
        let platform_port = command_port.checked_add(1).ok_or(Error::InvalidInput {
            reason: "mssim platform port overflow",
        })?;
        let tpm = tcp::connect(&format!("{host}:{command_port}"))?;
        let platform = tcp::connect(&format!("{host}:{platform_port}"))?;
        Ok(Self {
            tpm,
            platform,
            locality: 0,
        })
    }

    /// Parse `host:command_port`.
    pub fn from_addr(addr: &str) -> Result<Self> {
        let (host, port_s) = addr.rsplit_once(':').ok_or(Error::InvalidInput {
            reason: "mssim address must be host:port",
        })?;
        let port: u16 = port_s.parse().map_err(|_| Error::InvalidInput {
            reason: "invalid mssim port",
        })?;
        Self::connect(host, port)
    }

    /// Send a platform-channel command (harness uses POWER_ON / NV_ON).
    pub fn platform_command(&mut self, cmd: u32) -> Result<()> {
        self.platform
            .write_all(&cmd.to_be_bytes())
            .map_err(|source| Error::Tcti { source })?;
        let mut rsp = [0u8; 4];
        self.platform
            .read_exact(&mut rsp)
            .map_err(|e| Error::OutcomeUnknown {
                source: Some(e),
                reason: "short read of mssim platform response",
            })?;
        let code = u32::from_be_bytes(rsp);
        if code != 0 {
            return Err(Error::OutcomeUnknown {
                source: None,
                reason: "mssim platform command failed",
            });
        }
        Ok(())
    }

    /// Power on + NV on (platform power-on ≠ TPM2_Startup).
    pub fn power_on_nv(&mut self) -> Result<()> {
        self.platform_command(MS_SIM_POWER_ON)?;
        self.platform_command(MS_SIM_NV_ON)?;
        Ok(())
    }
}

impl Drop for MssimTcti {
    fn drop(&mut self) {
        let _ = self.tpm.write_all(&TPM_SESSION_END.to_be_bytes());
        let _ = self.platform.write_all(&TPM_SESSION_END.to_be_bytes());
    }
}

impl Tcti for MssimTcti {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        if command.len() < 10 {
            return Err(Error::InvalidInput {
                reason: "TPM command shorter than tag+size+code",
            });
        }
        let size = u32::try_from(command.len()).map_err(|_| Error::InvalidInput {
            reason: "command too large",
        })?;

        // send_sim_cmd_setup
        let mut setup = Vec::with_capacity(9);
        setup.extend_from_slice(&MS_SIM_TPM_SEND_COMMAND.to_be_bytes());
        setup.push(self.locality);
        setup.extend_from_slice(&size.to_be_bytes());
        self.tpm
            .write_all(&setup)
            .map_err(|e| Error::OutcomeUnknown {
                source: Some(e),
                reason: "mssim command setup write failed",
            })?;
        self.tpm
            .write_all(command)
            .map_err(|e| Error::OutcomeUnknown {
                source: Some(e),
                reason: "mssim command body write failed",
            })?;

        let resp = tcp::read_be_u32_tpm_frame(&mut self.tpm)?;
        let mut trash = [0u8; 4];
        self.tpm
            .read_exact(&mut trash)
            .map_err(|e| Error::OutcomeUnknown {
                source: Some(e),
                reason: "short read of mssim trailing zeros",
            })?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn from_addr_and_port_errors() {
        assert!(MssimTcti::from_addr("no-port").is_err());
        assert!(MssimTcti::from_addr("127.0.0.1:notanumber").is_err());
        assert!(MssimTcti::connect("127.0.0.1", u16::MAX).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn connect_rejects_unreachable_port() {
        assert!(MssimTcti::connect("127.0.0.1", 1).is_err());
    }

    fn bind_mssim_pair() -> (TcpListener, TcpListener, u16) {
        for port in (22_000u16..23_000).step_by(2) {
            let cmd = match TcpListener::bind(("127.0.0.1", port)) {
                Ok(l) => l,
                Err(_) => continue,
            };
            let plat = match TcpListener::bind(("127.0.0.1", port + 1)) {
                Ok(l) => l,
                Err(_) => continue,
            };
            return (cmd, plat, port);
        }
        panic!("no free mssim port pair");
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn fake_mssim_power_transmit_and_drop() {
        let (cmd_l, plat_l, port) = bind_mssim_pair();
        let (ready_tx, ready_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            // Match `MssimTcti::connect`: command socket first, then platform.
            let (mut cmd, _) = cmd_l.accept().expect("cmd accept");
            let (mut plat, _) = plat_l.accept().expect("plat accept");
            ready_tx.send(()).ok();
            // POWER_ON + NV_ON
            for _ in 0..2 {
                let mut req = [0u8; 4];
                plat.read_exact(&mut req).expect("plat cmd");
                plat.write_all(&0u32.to_be_bytes()).expect("plat rsp");
            }
            // TPM send: setup 9 bytes + body, then BE len + body + 4 zeros
            let mut setup = [0u8; 9];
            cmd.read_exact(&mut setup).expect("setup");
            let size = u32::from_be_bytes(setup[5..9].try_into().unwrap()) as usize;
            let mut body = vec![0u8; size];
            cmd.read_exact(&mut body).expect("body");
            let resp = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00];
            cmd.write_all(&(resp.len() as u32).to_be_bytes())
                .expect("len");
            cmd.write_all(&resp).expect("resp");
            cmd.write_all(&[0, 0, 0, 0]).expect("trail");
            // SESSION_END from Drop (best-effort)
            let mut end = [0u8; 4];
            let _ = cmd.read_exact(&mut end);
            let _ = plat.read_exact(&mut end);
        });

        let mut tcti = MssimTcti::from_addr(&format!("127.0.0.1:{port}")).expect("connect");
        ready_rx.recv().ok();
        tcti.power_on_nv().expect("power");
        assert!(tcti.transmit(&[1, 2, 3]).is_err());
        let cmd = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x44];
        let rsp = tcti.transmit(&cmd).expect("transmit");
        assert_eq!(rsp.len(), 10);
        drop(tcti);
        server.join().expect("server");
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn platform_command_nonzero_fails() {
        let (cmd_l, plat_l, port) = bind_mssim_pair();
        let server = std::thread::spawn(move || {
            let (_cmd, _) = cmd_l.accept().expect("cmd");
            let (mut plat, _) = plat_l.accept().expect("plat");
            let mut req = [0u8; 4];
            plat.read_exact(&mut req).expect("req");
            plat.write_all(&1u32.to_be_bytes()).expect("fail rsp");
            let mut end = [0u8; 4];
            let _ = plat.read_exact(&mut end);
        });
        let mut tcti = MssimTcti::connect("127.0.0.1", port).expect("connect");
        assert!(tcti.platform_command(MS_SIM_POWER_ON).is_err());
        drop(tcti);
        server.join().expect("server");
    }
}
