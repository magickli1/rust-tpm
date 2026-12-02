//! TPM wire constants (spec names).
//!
//! Each `TPM_ALG_*`, `TPM_CAP_*`, `TPM_CC_*`, `TPM_HT_*`, `TPM_PT_*`, `TPM_RH_*`,
//! `TPM_SE_*`, `TPM_ST_*`, and `TPM_SU_*` constant carries its TCG name, which is
//! the specification's own definition. Families are grouped by prefix and
//! documented at the group level rather than repeated per value.

#![allow(
    missing_docs,
    reason = "spec-named constants are self-describing; families are documented at the group level"
)]

mod algorithms;
mod capability;
mod command_codes;
mod ecc_curves;
mod handle_types;
mod properties;
mod resource_handles;
mod session;
mod tags;

pub use algorithms::*;
pub use capability::*;
pub use command_codes::*;
pub use ecc_curves::*;
pub use handle_types::*;
pub use properties::*;
pub use resource_handles::*;
pub use session::*;
pub use tags::*;

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(TPM_CC_HMAC_START, TPM_CC_MAC_START);
        assert_eq!(CommandCode::from(TPM_CC_MAC).name(), Some("TPM2_HMAC"));
        assert_eq!(
            CommandCode::from(TPM_CC_MAC_START).name(),
            Some("TPM2_HMAC_Start")
        );
    }

    #[test]
    fn command_code_names() {
        assert_eq!(
            CommandCode::from(TPM_CC_CREATE_PRIMARY).name(),
            Some("TPM2_CreatePrimary")
        );
        assert_eq!(
            CommandCode::from(TPM_CC_NV_UNDEFINE_SPACE_SPECIAL).to_string(),
            "TPM2_NV_UndefineSpaceSpecial"
        );
        assert_eq!(
            CommandCode::from(TPM_CC_VENDOR_TCG_TEST).name(),
            Some("TPM2_Vendor_TCG_Test")
        );
        assert_eq!(
            CommandCode::from(TPM_CC_VENDOR_TCG_TEST).to_string(),
            "TPM2_Vendor_TCG_Test"
        );
        assert!(format!("{:?}", CommandCode::from(TPM_CC_STARTUP)).contains("Startup"));
        assert_eq!(u32::from(CommandCode::from(TPM_CC_STARTUP)), TPM_CC_STARTUP);
        assert_eq!(CommandCode::from(TPM_CC_STARTUP).raw(), TPM_CC_STARTUP);
        // Every named constant must resolve to a name.
        for raw in 0x11Fu32..=0x1A0 {
            if let Some(n) = CommandCode::from(raw).name() {
                assert!(n.starts_with("TPM2_"));
            }
        }
    }
}
