//! Small helpers for byte `TPM2B_*` newtypes (`Debug` / `Display`).
//!
//! Encode/Decode live in each type file; this module does not hide MU.

use std::fmt;

/// Hex dump: `Name(aabb…)`.
pub(crate) fn fmt_hex(f: &mut fmt::Formatter<'_>, name: &str, bytes: &[u8]) -> fmt::Result {
    write!(f, "{name}(")?;
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    f.write_str(")")
}

/// Sensitive bytes: hex under `debug_assertions`; redacted in release.
///
/// Used for both [`Debug`](fmt::Debug) and [`Display`](fmt::Display) so release
/// builds never print secret material via either formatter.
pub(crate) fn fmt_sensitive(f: &mut fmt::Formatter<'_>, name: &str, bytes: &[u8]) -> fmt::Result {
    if cfg!(debug_assertions) {
        fmt_hex(f, name, bytes)
    } else {
        write!(f, "{name}([REDACTED] len={})", bytes.len())
    }
}
