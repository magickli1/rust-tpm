//! Device backend — character-device TCTI (`/dev/tpmrm0`, `/dev/tpm0`, …).

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use crate::tcti::error::{Error, Result};
use crate::tcti::frame;
use crate::tcti::Tcti;

/// Raw TPM command/response over a character device (no length prefix).
#[derive(Debug)]
pub struct DeviceTcti {
    path: PathBuf,
    file: std::fs::File,
}

impl DeviceTcti {
    /// Open `path` for read/write (e.g. `/dev/tpm0` or `/dev/tpmrm0`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        // Match tcti-device open flags on Unix; Windows uses the default open path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0);
        }
        let file = opts.open(&path).map_err(|source| Error::Tcti { source })?;
        Ok(Self { path, file })
    }

    /// Path used to open this transport.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Tcti for DeviceTcti {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        frame::transmit_raw(&mut self.file, command)
    }
}
