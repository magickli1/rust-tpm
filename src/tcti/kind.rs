//! Backend identifiers for runtime selection (no dynamic TCTI plugins).

/// Which static backend a [`crate::tcti::TctiNameConf`] names.
///
/// Backends are **linked at compile time** via Cargo features (`device`, `swtpm`, `mssim`);
/// there is no `tctildr` / shared-object loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TctiKind {
    /// `/dev/tpmrm0` character device (`feature = "device"`).
    Device,
    /// swtpm command TCP port (`feature = "swtpm"`).
    Swtpm,
    /// IBM / MS simulator (`feature = "mssim"`).
    Mssim,
}

impl TctiKind {
    /// Cargo feature that must be enabled for this backend.
    pub const fn feature_name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Swtpm => "swtpm",
            Self::Mssim => "mssim",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_names_match_conf() {
        assert_eq!(TctiKind::Device.feature_name(), "device");
        assert_eq!(TctiKind::Swtpm.feature_name(), "swtpm");
        assert_eq!(TctiKind::Mssim.feature_name(), "mssim");
    }
}
