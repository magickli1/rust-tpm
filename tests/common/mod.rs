//! Test-only simulator lifecycle helpers.
//!
//! The harness launches the simulator; the library under test speaks TPM commands.

#![allow(dead_code, reason = "shared by feature-gated integration tests")]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Pick an unused local TCP port.
pub fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

/// Even command port + companion control port = port+1.
///
/// Reserves both ports briefly so parallel integration tests do not collide.
pub fn even_command_port() -> u16 {
    for _ in 0..64 {
        let probe = free_tcp_port();
        let even = if probe.is_multiple_of(2) {
            probe
        } else {
            probe.saturating_sub(1).max(1024)
        };
        if even < 1024 {
            continue;
        }
        let Ok(cmd) = TcpListener::bind(("127.0.0.1", even)) else {
            continue;
        };
        let Ok(ctrl) = TcpListener::bind(("127.0.0.1", even + 1)) else {
            drop(cmd);
            continue;
        };
        drop(cmd);
        drop(ctrl);
        return even;
    }
    panic!("no free even TCP port pair for swtpm");
}

fn wait_for_tcp(addr: &str, child: &mut Child, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(addr).is_ok() {
            return;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    use std::io::Read;
                    let _ = stderr.read_to_string(&mut err);
                }
                if err.trim().is_empty() {
                    panic!("{label} exited early: {status}");
                }
                panic!("{label} exited early: {status}\n{err}");
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label} wait failed: {e}");
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("{label} did not accept connections on {addr}");
}

/// Running swtpm child started with `-p` (command) and `--ctrl` (control).
pub struct SwtpmInstance {
    child: Child,
    _state_dir: tempfile::TempDir,
    /// TPM command TCP port (`-p`).
    pub command_port: u16,
    /// Control channel TCP port (`command_port + 1`).
    pub control_port: u16,
}

impl SwtpmInstance {
    /// Start an swtpm socket instance for integration tests.
    pub fn start() -> Self {
        let state_dir = tempfile::tempdir().expect("swtpm state dir");
        let command_port = even_command_port();
        let control_port = command_port + 1;
        let ctrl = format!("type=tcp,port={control_port}");
        let mut child = Command::new("swtpm")
            .arg("socket")
            .arg("--tpm2")
            .arg("-p")
            .arg(command_port.to_string())
            .arg("--ctrl")
            .arg(&ctrl)
            .arg("--flags")
            .arg("not-need-init")
            .arg("--tpmstate")
            .arg(format!("dir={}", state_dir.path().display()))
            .arg("--locality")
            .arg("allow-set-locality")
            .current_dir(state_dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn swtpm (is it on PATH?)");

        let addr = format!("127.0.0.1:{command_port}");
        wait_for_tcp(&addr, &mut child, "swtpm");
        Self {
            child,
            _state_dir: state_dir,
            command_port,
            control_port,
        }
    }

    /// Command endpoint `127.0.0.1:port`.
    pub fn command_addr(&self) -> String {
        format!("127.0.0.1:{}", self.command_port)
    }
}

impl Drop for SwtpmInstance {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resolve `tpm_server` / `Simulator` / `tpm2-simulator` from env or PATH.
pub fn find_mssim_bin() -> PathBuf {
    if let Ok(p) = std::env::var("TPM_SERVER") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return path;
        }
    }
    for name in ["tpm_server", "Simulator", "tpm2-simulator"] {
        if let Ok(out) = Command::new("which").arg(name).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                let p = PathBuf::from(s.trim());
                if p.is_file() {
                    // Skip stub scripts that just `exit 0`.
                    if let Ok(bytes) = std::fs::read(&p) {
                        let text = String::from_utf8_lossy(&bytes);
                        if text.contains("exit 0") && !text.contains("exec") && bytes.len() < 64 {
                            continue;
                        }
                    }
                    return p;
                }
            }
        }
    }
    panic!(
        "mssim binary not found; set TPM_SERVER or install tpm_server/Simulator on PATH \
         (CI builds TrustedComputingGroup/TPM)"
    );
}

/// TCG reference simulator (`Simulator [PortNum]`; platform listens on `PortNum + 1`).
pub struct MssimInstance {
    child: Child,
    _state_dir: tempfile::TempDir,
    /// Command TCP port (positional argv); platform is `command_port + 1`.
    pub command_port: u16,
}

impl MssimInstance {
    /// Start TCG `Simulator PortNum` (or IBM-style aliases) in a fresh state dir.
    ///
    /// TrustedComputingGroup/TPM accepts a **positional** port (`Usage: PROG [PortNum]
    /// [opts]`), not IBM `tpm_server -port N`. Pass `-m` so NV is manufactured into
    /// the empty tempdir on first boot.
    pub fn start() -> Self {
        let bin = find_mssim_bin();
        let state_dir = tempfile::tempdir().expect("mssim state dir");
        let command_port = even_command_port();
        let mut child = Command::new(&bin)
            .arg(command_port.to_string())
            .arg("-m")
            .current_dir(state_dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));

        let cmd_addr = format!("127.0.0.1:{command_port}");
        let plat_addr = format!("127.0.0.1:{}", command_port + 1);
        wait_for_tcp(&cmd_addr, &mut child, "mssim command");
        // Platform port should also be up.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(&plat_addr).is_ok() {
                return Self {
                    child,
                    _state_dir: state_dir,
                    command_port,
                };
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("mssim platform port not ready on {plat_addr}");
    }

    /// Command endpoint.
    pub fn command_addr(&self) -> String {
        format!("127.0.0.1:{}", self.command_port)
    }

    /// Path hint for debugging.
    pub fn state_dir(&self) -> &Path {
        self._state_dir.path()
    }
}

impl Drop for MssimInstance {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Define a scratch index, write a payload, and check that the TPM returns it.
pub fn check_nv_roundtrip<T: rust_tpm::Tcti>(
    ctx: &mut rust_tpm::Context<T>,
    index: u32,
    payload: &[u8],
) {
    use rust_tpm::{
        HashingAlgorithm, MaxNvBuffer, NvAuth, NvIndexAttributes, NvIndexHandle, NvPublicBuilder,
        Provision,
    };
    assert!(!payload.is_empty());
    let data = MaxNvBuffer::try_from(payload).expect("NV payload size");
    let index = NvIndexHandle::new(index).expect("NV index");
    let size = u16::try_from(payload.len()).unwrap();
    let public = NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(size)
        .build()
        .expect("NV public area");
    ctx.nv_define_space(Provision::Owner, None, public)
        .expect("NV_DefineSpace");
    ctx.nv_write(NvAuth::Owner, index, data, 0)
        .expect("NV_Write");
    let readback = ctx.nv_read(NvAuth::Owner, index, size, 0).expect("NV_Read");
    assert_eq!(readback.as_bytes(), payload);
}
