//! TPM wire constants and small structures.

mod command_codes;

pub use command_codes::*;

/// TPM_ST_NO_SESSIONS
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM_ST_SESSIONS
pub const TPM_ST_SESSIONS: u16 = 0x8002;
/// Startup or shutdown mode (`TPM_SU`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum StartupType {
    /// Initialize or shut down without resuming saved state.
    Clear = 0,
    /// Save or resume TPM state.
    State = 1,
}

/// TPM_SU_CLEAR
pub const TPM_SU_CLEAR: u16 = 0x0000;
/// TPM_CAP_HANDLES
pub const TPM_CAP_HANDLES: u32 = 0x0000_0001;
/// TPM_CAP_TPM_PROPERTIES
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
/// TPM_HT_LOADED_SESSION (property = type << 24).
pub const TPM_HT_LOADED_SESSION: u32 = 0x0200_0000;
/// TPM_RC_HANDLE / reference to missing handle (common cleanup non-fatal).
pub const TPM_RC_HANDLE: u32 = 0x0000_018B;
/// TPM_PT_FAMILY_INDICATOR
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
/// Conventional TPM 2.0 family indicator value (`"2.0"` as four bytes).
pub const TPM_PT_FAMILY_INDICATOR_VALUE: u32 = 0x322E_3000;
/// TPM_PT_MAX_DIGEST — size of the largest digest (GetRandom bound).
pub const TPM_PT_MAX_DIGEST: u32 = 0x0000_010C;
/// TPM_PT_INPUT_BUFFER — size of the TPM input buffer.
pub const TPM_PT_INPUT_BUFFER: u32 = 0x0000_010D;
/// TPM_RC_SUCCESS
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
/// TPM_RC_RETRY (warn)
pub const TPM_RC_RETRY: u32 = 0x0000_0922;
/// TPM_RC_TESTING (warn)
pub const TPM_RC_TESTING: u32 = 0x0000_090A;
/// TPM_RH_NULL
pub const TPM_RH_NULL: u32 = 0x4000_0007;
/// TPM_RH_OWNER
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// TPM_RH_PLATFORM
pub const TPM_RH_PLATFORM: u32 = 0x4000_000C;
/// TPM_RH_LOCKOUT
pub const TPM_RH_LOCKOUT: u32 = 0x4000_000A;
/// TPM_RH_ENDORSEMENT
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
/// TPM_RS_PW
pub const TPM_RS_PW: u32 = 0x4000_0009;
/// TPM_SE_HMAC
pub const TPM_SE_HMAC: u8 = 0x00;
/// TPM_SE_POLICY
pub const TPM_SE_POLICY: u8 = 0x01;
/// TPM_ALG_RSA
pub const TPM_ALG_RSA: u16 = 0x0001;
/// TPM_ALG_SHA256
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// TPM_ALG_NULL
pub const TPM_ALG_NULL: u16 = 0x0010;
/// TPM_ALG_ECC
pub const TPM_ALG_ECC: u16 = 0x0023;
/// TPM_ALG_AES
pub const TPM_ALG_AES: u16 = 0x0006;
/// TPM_ALG_CFB
pub const TPM_ALG_CFB: u16 = 0x0043;
/// TPM_ALG_KEYEDHASH
pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
/// TPM_ALG_ECDSA
pub const TPM_ALG_ECDSA: u16 = 0x0018;
/// TPM_ST_HASHCHECK
pub const TPM_ST_HASHCHECK: u16 = 0x8024;
/// TPM_ST_VERIFIED — tag for `TPMT_TK_VERIFIED` (PolicyAuthorize checkTicket).
pub const TPM_ST_VERIFIED: u16 = 0x8022;
/// TPMA_OBJECT: fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|sign
pub const TPMA_OBJECT_SIGN_DEFAULT: u32 = 0x0004_0072;
/// TPMA_OBJECT: fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign (IAK)
pub const TPMA_OBJECT_IAK_SIGN: u32 = 0x0005_0072;
/// TPM_ECC_NIST_P256
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
/// TPMA_OBJECT storage default (fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|decrypt|restricted)
pub const TPMA_OBJECT_STORAGE_DEFAULT: u32 = 0x0003_0072;

/// Fixed 10-byte command/response header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Session tag.
    pub tag: u16,
    /// Total structure size including this header.
    pub size: u32,
    /// Command code (request) or response code (response).
    pub code: u32,
}

impl Header {
    /// Encode a no-sessions request header.
    pub fn request(command_code: u32, size: u32) -> Self {
        Self {
            tag: TPM_ST_NO_SESSIONS,
            size,
            code: command_code,
        }
    }

    /// Encode a sessions-tagged request header.
    pub fn request_sessions(command_code: u32, size: u32) -> Self {
        Self {
            tag: TPM_ST_SESSIONS,
            size,
            code: command_code,
        }
    }

    /// Serialize to 10 big-endian bytes.
    pub fn to_bytes(self) -> [u8; 10] {
        let mut out = [0u8; 10];
        out[0..2].copy_from_slice(&self.tag.to_be_bytes());
        out[2..6].copy_from_slice(&self.size.to_be_bytes());
        out[6..10].copy_from_slice(&self.code.to_be_bytes());
        out
    }

    /// Parse a 10-byte header.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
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

/// One `TPMS_TAGGED_PROPERTY` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaggedProperty {
    /// Property identifier.
    pub property: u32,
    /// Property value.
    pub value: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header::request(TPM_CC_GET_CAPABILITY, 22);
        let b = h.to_bytes();
        assert_eq!(Header::from_bytes(&b), Some(h));
    }

    #[test]
    fn command_codes_match_tss2_baseline() {
        assert_eq!(TPM_CC_EVICT_CONTROL, 0x0000_0120);
        assert_eq!(TPM_CC_NV_UNDEFINE_SPACE, 0x0000_0122);
        assert_eq!(TPM_CC_NV_DEFINE_SPACE, 0x0000_012A);
        assert_eq!(TPM_CC_PCR_ALLOCATE, 0x0000_012B);
        assert_eq!(TPM_CC_STIR_RANDOM, 0x0000_0146);
        assert_eq!(TPM_CC_CREATE, 0x0000_0153);
        assert_eq!(TPM_CC_LOAD, 0x0000_0157);
        assert_eq!(TPM_CC_GET_RANDOM, 0x0000_017B);
        assert_eq!(TPM_CC_PCR_READ, 0x0000_017E);
        assert_eq!(TPM_CC_HMAC, TPM_CC_MAC);
    }
}
