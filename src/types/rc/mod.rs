//! TPM / TSS response-code decoding (`TPM_RC`, layered TSS encoding).

mod rc_code;

use std::fmt;

use rc_code::{FMT0, FMT1, TSS_BASE, WARN};

const LAYER_TPM: u8 = 0;
const LAYER_RESMGR_TPM: u8 = 11;
const RC_FMT1: u32 = 1 << 7;
const RC_FMT1_P: u32 = 1 << 6;
const RC_FMT0_V: u32 = 1 << 8;
const RC_FMT0_T: u32 = 1 << 10;
const RC_FMT0_S: u32 = 1 << 11;

/// A raw TPM (or layered TSS) response code.
#[doc(alias = "TPM_RC")]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResponseCode(u32);

/// Which part of the command a format-one response code refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RcSubject {
    /// Handle area entry (1-based).
    Handle(u8),
    /// Parameter (1-based).
    Parameter(u8),
    /// Authorization session (1-based).
    Session(u8),
}

macro_rules! rc_consts {
    ($($(#[$m:meta])* $name:ident = $value:expr;)*) => {
        impl ResponseCode {
            $($(#[$m])* pub const $name: Self = Self($value);)*
        }
    };
}

rc_consts! {
    /// `TPM_RC_SUCCESS`
    SUCCESS = 0x000;
    /// `TPM_RC_INITIALIZE`
    INITIALIZE = 0x100;
    /// `TPM_RC_FAILURE`
    FAILURE = 0x101;
    /// `TPM_RC_SEQUENCE`
    SEQUENCE = 0x103;
    /// `TPM_RC_DISABLED`
    DISABLED = 0x120;
    /// `TPM_RC_EXCLUSIVE`
    EXCLUSIVE = 0x121;
    /// `TPM_RC_AUTH_TYPE`
    AUTH_TYPE = 0x124;
    /// `TPM_RC_AUTH_MISSING`
    AUTH_MISSING = 0x125;
    /// `TPM_RC_POLICY`
    POLICY = 0x126;
    /// `TPM_RC_PCR`
    PCR = 0x127;
    /// `TPM_RC_PCR_CHANGED`
    PCR_CHANGED = 0x128;
    /// `TPM_RC_UPGRADE`
    UPGRADE = 0x12D;
    /// `TPM_RC_TOO_MANY_CONTEXTS`
    TOO_MANY_CONTEXTS = 0x12E;
    /// `TPM_RC_AUTH_UNAVAILABLE`
    AUTH_UNAVAILABLE = 0x12F;
    /// `TPM_RC_REBOOT`
    REBOOT = 0x130;
    /// `TPM_RC_UNBALANCED`
    UNBALANCED = 0x131;
    /// `TPM_RC_COMMAND_SIZE`
    COMMAND_SIZE = 0x142;
    /// `TPM_RC_COMMAND_CODE`
    COMMAND_CODE = 0x143;
    /// `TPM_RC_AUTHSIZE`
    AUTHSIZE = 0x144;
    /// `TPM_RC_AUTH_CONTEXT`
    AUTH_CONTEXT = 0x145;
    /// `TPM_RC_NV_RANGE`
    NV_RANGE = 0x146;
    /// `TPM_RC_NV_SIZE`
    NV_SIZE = 0x147;
    /// `TPM_RC_NV_LOCKED`
    NV_LOCKED = 0x148;
    /// `TPM_RC_NV_AUTHORIZATION`
    NV_AUTHORIZATION = 0x149;
    /// `TPM_RC_NV_UNINITIALIZED`
    NV_UNINITIALIZED = 0x14A;
    /// `TPM_RC_NV_SPACE`
    NV_SPACE = 0x14B;
    /// `TPM_RC_NV_DEFINED`
    NV_DEFINED = 0x14C;
    /// `TPM_RC_BAD_CONTEXT`
    BAD_CONTEXT = 0x150;
    /// `TPM_RC_CPHASH`
    CPHASH = 0x151;
    /// `TPM_RC_PARENT`
    PARENT = 0x152;
    /// `TPM_RC_NEEDS_TEST`
    NEEDS_TEST = 0x153;
    /// `TPM_RC_NO_RESULT`
    NO_RESULT = 0x154;
    /// `TPM_RC_SENSITIVE`
    SENSITIVE = 0x155;
    /// `TPM_RC_ASYMMETRIC`
    ASYMMETRIC = 0x081;
    /// `TPM_RC_ATTRIBUTES`
    ATTRIBUTES = 0x082;
    /// `TPM_RC_HASH`
    HASH = 0x083;
    /// `TPM_RC_VALUE`
    VALUE = 0x084;
    /// `TPM_RC_HIERARCHY`
    HIERARCHY = 0x085;
    /// `TPM_RC_KEY_SIZE`
    KEY_SIZE = 0x087;
    /// `TPM_RC_MGF`
    MGF = 0x088;
    /// `TPM_RC_MODE`
    MODE = 0x089;
    /// `TPM_RC_TYPE`
    TYPE = 0x08A;
    /// `TPM_RC_HANDLE`
    HANDLE = 0x08B;
    /// `TPM_RC_KDF`
    KDF = 0x08C;
    /// `TPM_RC_RANGE`
    RANGE = 0x08D;
    /// `TPM_RC_AUTH_FAIL`
    AUTH_FAIL = 0x08E;
    /// `TPM_RC_NONCE`
    NONCE = 0x08F;
    /// `TPM_RC_PP`
    PP = 0x090;
    /// `TPM_RC_SCHEME`
    SCHEME = 0x092;
    /// `TPM_RC_SIZE`
    SIZE = 0x095;
    /// `TPM_RC_SYMMETRIC`
    SYMMETRIC = 0x096;
    /// `TPM_RC_TAG`
    TAG = 0x097;
    /// `TPM_RC_SELECTOR`
    SELECTOR = 0x098;
    /// `TPM_RC_INSUFFICIENT`
    INSUFFICIENT = 0x09A;
    /// `TPM_RC_SIGNATURE`
    SIGNATURE = 0x09B;
    /// `TPM_RC_KEY`
    KEY = 0x09C;
    /// `TPM_RC_POLICY_FAIL`
    POLICY_FAIL = 0x09D;
    /// `TPM_RC_INTEGRITY`
    INTEGRITY = 0x09F;
    /// `TPM_RC_TICKET`
    TICKET = 0x0A0;
    /// `TPM_RC_RESERVED_BITS`
    RESERVED_BITS = 0x0A1;
    /// `TPM_RC_BAD_AUTH`
    BAD_AUTH = 0x0A2;
    /// `TPM_RC_EXPIRED`
    EXPIRED = 0x0A3;
    /// `TPM_RC_POLICY_CC`
    POLICY_CC = 0x0A4;
    /// `TPM_RC_BINDING`
    BINDING = 0x0A5;
    /// `TPM_RC_CURVE`
    CURVE = 0x0A6;
    /// `TPM_RC_ECC_POINT`
    ECC_POINT = 0x0A7;
    /// `TPM_RC_CONTEXT_GAP`
    CONTEXT_GAP = 0x901;
    /// `TPM_RC_OBJECT_MEMORY`
    OBJECT_MEMORY = 0x902;
    /// `TPM_RC_SESSION_MEMORY`
    SESSION_MEMORY = 0x903;
    /// `TPM_RC_MEMORY`
    MEMORY = 0x904;
    /// `TPM_RC_SESSION_HANDLES`
    SESSION_HANDLES = 0x905;
    /// `TPM_RC_OBJECT_HANDLES`
    OBJECT_HANDLES = 0x906;
    /// `TPM_RC_LOCALITY`
    LOCALITY = 0x907;
    /// `TPM_RC_YIELDED`
    YIELDED = 0x908;
    /// `TPM_RC_CANCELED`
    CANCELED = 0x909;
    /// `TPM_RC_TESTING`
    TESTING = 0x90A;
    /// `TPM_RC_REFERENCE_H0`
    REFERENCE_H0 = 0x910;
    /// `TPM_RC_REFERENCE_S0`
    REFERENCE_S0 = 0x918;
    /// `TPM_RC_NV_RATE`
    NV_RATE = 0x920;
    /// `TPM_RC_LOCKOUT`
    LOCKOUT = 0x921;
    /// `TPM_RC_RETRY`
    RETRY = 0x922;
    /// `TPM_RC_NV_UNAVAILABLE`
    NV_UNAVAILABLE = 0x923;
}

impl ResponseCode {
    /// Wrap a raw 32-bit response code.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Raw 32-bit value.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// TSS layer number (bits 16..23; 0 = TPM).
    pub fn layer(self) -> u8 {
        (self.0 >> 16) as u8
    }

    /// `true` for `TPM_RC_SUCCESS` in any layer.
    pub fn is_success(self) -> bool {
        self.0 & 0xFFFF == 0
    }

    fn is_tpm_layer(self) -> bool {
        matches!(self.layer(), LAYER_TPM | LAYER_RESMGR_TPM)
    }

    /// Format-one code (bit 7): refers to a handle, session, or parameter.
    pub fn is_format_one(self) -> bool {
        self.is_tpm_layer() && self.0 & RC_FMT1 != 0
    }

    /// Format-zero warning (bit 11 with the 2.0 version bit set).
    pub fn is_warning(self) -> bool {
        self.is_tpm_layer()
            && !self.is_format_one()
            && self.0 & RC_FMT0_V != 0
            && self.0 & RC_FMT0_S != 0
    }

    /// Format-zero vendor-defined code (bit 10).
    pub fn is_vendor(self) -> bool {
        self.is_tpm_layer() && !self.is_format_one() && self.0 & RC_FMT0_T != 0
    }

    /// Error number: format one bits 0..5, format zero bits 0..6.
    pub fn error_number(self) -> u8 {
        if self.is_format_one() {
            (self.0 & 0x3F) as u8
        } else {
            (self.0 & 0x7F) as u8
        }
    }

    /// Code with the handle/session/parameter selector cleared (format one only).
    pub fn base(self) -> ResponseCode {
        if self.is_format_one() {
            Self(self.0 & !(RC_FMT1_P | 0xF00))
        } else {
            self
        }
    }

    /// Handle, session, or parameter the code refers to (format one only).
    pub fn subject(self) -> Option<RcSubject> {
        if !self.is_format_one() {
            return None;
        }
        let n = ((self.0 >> 8) & 0xF) as u8;
        Some(if self.0 & RC_FMT1_P != 0 {
            RcSubject::Parameter(n)
        } else if n & 0x8 != 0 {
            RcSubject::Session(n & 0x7)
        } else {
            RcSubject::Handle(n & 0x7)
        })
    }

    fn entry(self) -> Option<(&'static str, &'static str)> {
        let num = self.error_number();
        let table = if self.is_tpm_layer() {
            if self.is_success() || self.is_vendor() {
                return None;
            }
            if self.is_format_one() {
                FMT1
            } else if self.0 & RC_FMT0_V == 0 {
                return None;
            } else if self.is_warning() {
                WARN
            } else {
                FMT0
            }
        } else if layer_name(self.layer()).is_some() && self.layer() != 12 {
            return TSS_BASE
                .iter()
                .find(|(n, _, _)| u32::from(*n) == self.0 & 0xFFFF)
                .map(|(_, m, d)| (*m, *d));
        } else {
            return None;
        };
        table
            .iter()
            .find(|(n, _, _)| *n == num)
            .map(|(_, m, d)| (*m, *d))
    }

    /// Spec mnemonic, e.g. `"TPM_RC_AUTH_FAIL"`.
    pub fn mnemonic(self) -> Option<&'static str> {
        if self.is_tpm_layer() && self.is_success() {
            return Some("TPM_RC_SUCCESS");
        }
        self.entry().map(|(m, _)| m)
    }

    /// Human-readable description when known.
    pub fn description(self) -> Option<&'static str> {
        self.entry().map(|(_, d)| d)
    }
}

impl From<u32> for ResponseCode {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<ResponseCode> for u32 {
    fn from(rc: ResponseCode) -> Self {
        rc.0
    }
}

impl fmt::Debug for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResponseCode(0x{:08X}", self.0)?;
        if let Some(m) = self.mnemonic() {
            write!(f, " {m}")?;
        }
        f.write_str(")")
    }
}

fn layer_name(layer: u8) -> Option<&'static str> {
    Some(match layer {
        0 => "tpm",
        6 => "fapi",
        7 => "esapi",
        8 => "sys",
        9 => "mu",
        10 => "tcti",
        11 => "rmt",
        12 => "rm",
        13 => "policy",
        _ => return None,
    })
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layer = self.layer();
        match layer_name(layer) {
            Some(name) => write!(f, "{name}:")?,
            None => write!(f, "{layer}:")?,
        }
        let err_bits = self.0 & 0xFFFF;
        if !self.is_tpm_layer() {
            if layer_name(layer).is_none() || layer == 12 {
                return write!(f, "0x{:X}", self.0);
            }
            if err_bits == 0 {
                return f.write_str("success");
            }
            return match self.entry() {
                Some((m, d)) => write!(f, "{m}: {d}"),
                None => write!(f, "0x{err_bits:X}"),
            };
        }
        if err_bits == 0 {
            return f.write_str("success");
        }
        if self.is_format_one() {
            match self.subject() {
                Some(RcSubject::Parameter(i)) => write_subject(f, "parameter", i)?,
                Some(RcSubject::Session(i)) => write_subject(f, "session", i)?,
                Some(RcSubject::Handle(i)) => write_subject(f, "handle", i)?,
                None => {}
            }
            return match self.entry() {
                Some((m, d)) => write!(f, "{m}: {d}"),
                None => write!(f, "unknown error num: 0x{:X}", self.error_number()),
            };
        }
        let kind = if self.0 & RC_FMT0_S != 0 {
            "warn"
        } else {
            "error"
        };
        if self.0 & RC_FMT0_V == 0 {
            return write!(f, "{kind}(1.2): unknown version 1.2 error code");
        }
        if self.is_vendor() {
            return write!(
                f,
                "{kind}(2.0): Vendor specific error: 0x{:X}",
                self.error_number()
            );
        }
        match self.entry() {
            Some((m, d)) => write!(f, "{kind}(2.0): {m}: {d}"),
            None => write!(f, "0x{err_bits:X}"),
        }
    }
}

fn write_subject(f: &mut fmt::Formatter<'_>, kind: &str, index: u8) -> fmt::Result {
    if index == 0 {
        write!(f, "{kind}(unk):")
    } else {
        write!(f, "{kind}({index}):")
    }
}

/// Structured view of a response code (used by `rust-tpm rc-decode --json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct DecodedResponseCode {
    /// Raw 32-bit value.
    pub raw: u32,
    /// TSS layer number.
    pub layer: u8,
    /// `"success"`, `"fmt0"`, `"fmt1"`, or `"tss"` (non-TPM layer).
    pub format: &'static str,
    /// Format-zero warning.
    pub warning: bool,
    /// Vendor-defined code.
    pub vendor: bool,
    /// `"handle"`, `"session"`, or `"parameter"` for format-one codes.
    pub subject: Option<&'static str>,
    /// 1-based subject index (`0` when unspecified).
    pub index: Option<u8>,
    /// Error number field.
    pub error_number: u8,
    /// Spec mnemonic when known.
    pub mnemonic: Option<&'static str>,
    /// Human-readable description when known.
    pub description: Option<&'static str>,
}

/// Decode `raw` into its structured fields.
pub fn decode_response_code(raw: u32) -> DecodedResponseCode {
    let rc = ResponseCode(raw);
    let format = if !rc.is_tpm_layer() {
        "tss"
    } else if rc.is_success() {
        "success"
    } else if rc.is_format_one() {
        "fmt1"
    } else {
        "fmt0"
    };
    let (subject, index) = match rc.subject() {
        Some(RcSubject::Handle(i)) => (Some("handle"), Some(i)),
        Some(RcSubject::Session(i)) => (Some("session"), Some(i)),
        Some(RcSubject::Parameter(i)) => (Some("parameter"), Some(i)),
        None => (None, None),
    };
    DecodedResponseCode {
        raw,
        layer: rc.layer(),
        format,
        warning: rc.is_warning(),
        vendor: rc.is_vendor(),
        subject,
        index,
        error_number: rc.error_number(),
        mnemonic: rc.mnemonic(),
        description: rc.description(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strip the `TPM_RC_X: ` / `TSS2_BASE_RC_X: ` mnemonic segment for golden-string comparison.
    fn without_mnemonic(s: &str) -> String {
        let rc = s.find("TPM_RC_").or_else(|| s.find("TSS2_")).map(|start| {
            let end = s[start..].find(": ").map(|e| start + e + 2).unwrap();
            format!("{}{}", &s[..start], &s[end..])
        });
        rc.unwrap_or_else(|| s.to_string())
    }

    /// Outputs captured from `/usr/bin/tpm2_rc_decode`.
    const GOLDEN: &[(u32, &str)] = &[
        (0x1d5, "tpm:parameter(1):structure is the wrong size"),
        (
            0x98e,
            "tpm:session(1):the authorization HMAC check failed and DA counter incremented",
        ),
        (
            0x922,
            "tpm:warn(2.0): the TPM was not able to start the command",
        ),
        (
            0x80001,
            "sys:Catch all for all errors not otherwise specified",
        ),
        (0xb0143, "rmt:error(2.0): command code not supported"),
        (0x5ff, "tpm:parameter(5):unknown error num: 0x3F"),
        (
            0x100,
            "tpm:error(2.0): TPM not initialized by TPM2_Startup or already initialized",
        ),
        (0x0, "tpm:success"),
        (
            0x9a2,
            "tpm:session(1):authorization failure without DA implications",
        ),
        (0x3f, "tpm:error(1.2): unknown version 1.2 error code"),
        (
            0x1c4,
            "tpm:parameter(1):value is out of range or is not correct for the context",
        ),
        (0x501, "tpm:error(2.0): Vendor specific error: 0x1"),
        (0x7ff, "tpm:parameter(7):unknown error num: 0x3F"),
        (0x4c0, "tpm:parameter(4):unknown error num: 0x0"),
        (0x902, "tpm:warn(2.0): out of memory for object contexts"),
        (
            0xa0001,
            "tcti:Catch all for all errors not otherwise specified",
        ),
        (0x60002, "fapi:If called functionality isn't implemented"),
    ];

    #[test]
    fn golden_vectors_match_tpm2_rc_decode() {
        for (raw, want) in GOLDEN {
            let got = ResponseCode::from_raw(*raw).to_string();
            assert_eq!(without_mnemonic(&got), *want, "rc 0x{raw:X} -> {got}");
        }
    }

    #[test]
    fn display_inserts_mnemonic() {
        assert_eq!(
            ResponseCode::from_raw(0x98e).to_string(),
            "tpm:session(1):TPM_RC_AUTH_FAIL: the authorization HMAC check failed and DA counter incremented"
        );
        assert_eq!(
            ResponseCode::from_raw(0x922).to_string(),
            "tpm:warn(2.0): TPM_RC_RETRY: the TPM was not able to start the command"
        );
    }

    #[test]
    fn field_accessors() {
        let rc = ResponseCode::from_raw(0x98e);
        assert!(rc.is_format_one());
        assert_eq!(rc.base(), ResponseCode::AUTH_FAIL);
        assert_eq!(rc.subject(), Some(RcSubject::Session(1)));
        assert_eq!(rc.mnemonic(), Some("TPM_RC_AUTH_FAIL"));
        let rc = ResponseCode::from_raw(0x8d5);
        assert_eq!(rc.subject(), Some(RcSubject::Parameter(8)));
        assert_eq!(rc.base(), ResponseCode::SIZE);
        let rc = ResponseCode::from_raw(0x18b);
        assert_eq!(rc.subject(), Some(RcSubject::Handle(1)));
        assert_eq!(rc.base(), ResponseCode::HANDLE);
        assert!(ResponseCode::RETRY.is_warning());
        assert!(!ResponseCode::INITIALIZE.is_warning());
        assert!(ResponseCode::from_raw(0x501).is_vendor());
        assert_eq!(ResponseCode::INITIALIZE.subject(), None);
        assert_eq!(ResponseCode::SUCCESS.mnemonic(), Some("TPM_RC_SUCCESS"));
        assert_eq!(ResponseCode::from_raw(0x80001).layer(), 8);
        assert_eq!(u32::from(ResponseCode::from(0x101u32)), 0x101);
        assert!(format!("{:?}", ResponseCode::FAILURE).contains("TPM_RC_FAILURE"));
    }

    #[test]
    fn unknown_layers_and_codes_never_panic() {
        assert_eq!(ResponseCode::from_raw(0x10003).to_string(), "1:0x10003");
        assert_eq!(ResponseCode::from_raw(0xc0005).to_string(), "rm:0xC0005");
        assert_eq!(ResponseCode::from_raw(0x8007f).to_string(), "sys:0x7F");
        assert_eq!(ResponseCode::from_raw(0x80000).to_string(), "sys:success");
        assert_eq!(ResponseCode::from_raw(0x17f).to_string(), "tpm:0x17F");
        assert_eq!(
            ResponseCode::from_raw(0x80b).to_string(),
            "tpm:warn(1.2): unknown version 1.2 error code"
        );
        for raw in (0..=0xFFFFu32).step_by(7) {
            let _ = ResponseCode::from_raw(raw).to_string();
            let _ = decode_response_code(raw | 0x000b_0000);
        }
    }

    #[test]
    fn every_table_code_round_trips() {
        for (n, m, d) in FMT1 {
            for (flags, subject) in [
                (0x040 | 0x100, RcSubject::Parameter(1)),
                (0x200, RcSubject::Handle(2)),
                (0x900, RcSubject::Session(1)),
            ] {
                let rc = ResponseCode::from_raw(0x080 | flags | u32::from(*n));
                assert_eq!(rc.mnemonic(), Some(*m));
                assert_eq!(rc.description(), Some(*d));
                assert_eq!(rc.subject(), Some(subject));
                assert_eq!(rc.base().raw(), 0x080 | u32::from(*n));
            }
        }
        for (n, m, d) in WARN {
            let rc = ResponseCode::from_raw(0x900 | u32::from(*n));
            assert!(rc.is_warning());
            assert_eq!((rc.mnemonic(), rc.description()), (Some(*m), Some(*d)));
            assert_eq!(rc.to_string(), format!("tpm:warn(2.0): {m}: {d}"));
        }
        for (n, m, d) in FMT0 {
            let rc = ResponseCode::from_raw(0x100 | u32::from(*n));
            assert_eq!((rc.mnemonic(), rc.description()), (Some(*m), Some(*d)));
            assert_eq!(rc.to_string(), format!("tpm:error(2.0): {m}: {d}"));
        }
        for (n, m, d) in TSS_BASE {
            let rc = ResponseCode::from_raw(0x0007_0000 | u32::from(*n));
            assert_eq!(rc.to_string(), format!("esapi:{m}: {d}"));
        }
    }

    #[test]
    fn decoded_fields() {
        let d = decode_response_code(0x98e);
        assert_eq!(d.format, "fmt1");
        assert_eq!(d.subject, Some("session"));
        assert_eq!(d.index, Some(1));
        assert_eq!(d.mnemonic, Some("TPM_RC_AUTH_FAIL"));
        assert_eq!(decode_response_code(0).format, "success");
        assert_eq!(decode_response_code(0x922).format, "fmt0");
        assert!(decode_response_code(0x922).warning);
        assert_eq!(decode_response_code(0x80001).format, "tss");
        assert_eq!(decode_response_code(0x501).subject, None);
        let p = decode_response_code(0x1d5);
        assert_eq!((p.subject, p.index), (Some("parameter"), Some(1)));
        let h = decode_response_code(0x18b);
        assert_eq!(h.subject, Some("handle"));
    }
}
