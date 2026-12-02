//! TPM command codes (TCG TPM 2.0 Library Part 2).

#![allow(
    missing_docs,
    reason = "bulk TPM_CC_* constants mirrored from tss2 headers"
)]

macro_rules! command_codes {
    (
        $($name:ident = $value:literal, $doc:literal, $label:literal;)*
        @aliases $($alias:ident = $canon:ident, $adoc:literal;)*
    ) => {
        $(
            #[doc = $doc]
            pub const $name: u32 = $value;
        )*
        $(
            #[doc = $adoc]
            pub const $alias: u32 = $canon;
        )*

        impl CommandCode {
            /// Spec command name, e.g. `"TPM2_CreatePrimary"` (`None` for unknown codes).
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($name => Some($label),)*
                    _ => None,
                }
            }
        }
    };
}

/// A TPM command code (`TPM_CC`).
#[doc(alias = "TPM_CC")]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CommandCode(u32);

impl CommandCode {
    /// Raw 32-bit value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

// One row is the value, the spec constant name, and the TPM2_* command name.
// Aliases (MAC / MAC_Start) share the canonical code so the name table cannot drift.
command_codes! {
    TPM_CC_NV_UNDEFINE_SPACE_SPECIAL = 0x0000011F, "TPM_CC_NV_UndefineSpaceSpecial", "TPM2_NV_UndefineSpaceSpecial";
    TPM_CC_EVICT_CONTROL = 0x00000120, "TPM_CC_EvictControl", "TPM2_EvictControl";
    TPM_CC_HIERARCHY_CONTROL = 0x00000121, "TPM_CC_HierarchyControl", "TPM2_HierarchyControl";
    TPM_CC_NV_UNDEFINE_SPACE = 0x00000122, "TPM_CC_NV_UndefineSpace", "TPM2_NV_UndefineSpace";
    TPM_CC_CHANGE_EPS = 0x00000124, "TPM_CC_ChangeEPS", "TPM2_ChangeEPS";
    TPM_CC_CHANGE_PPS = 0x00000125, "TPM_CC_ChangePPS", "TPM2_ChangePPS";
    TPM_CC_CLEAR = 0x00000126, "TPM_CC_Clear", "TPM2_Clear";
    TPM_CC_CLEAR_CONTROL = 0x00000127, "TPM_CC_ClearControl", "TPM2_ClearControl";
    TPM_CC_CLOCK_SET = 0x00000128, "TPM_CC_ClockSet", "TPM2_ClockSet";
    TPM_CC_HIERARCHY_CHANGE_AUTH = 0x00000129, "TPM_CC_HierarchyChangeAuth", "TPM2_HierarchyChangeAuth";
    TPM_CC_NV_DEFINE_SPACE = 0x0000012A, "TPM_CC_NV_DefineSpace", "TPM2_NV_DefineSpace";
    TPM_CC_PCR_ALLOCATE = 0x0000012B, "TPM_CC_PCR_Allocate", "TPM2_PCR_Allocate";
    TPM_CC_PCR_SET_AUTH_POLICY = 0x0000012C, "TPM_CC_PCR_SetAuthPolicy", "TPM2_PCR_SetAuthPolicy";
    TPM_CC_PP_COMMANDS = 0x0000012D, "TPM_CC_PP_Commands", "TPM2_PP_Commands";
    TPM_CC_SET_PRIMARY_POLICY = 0x0000012E, "TPM_CC_SetPrimaryPolicy", "TPM2_SetPrimaryPolicy";
    TPM_CC_FIELD_UPGRADE_START = 0x0000012F, "TPM_CC_FieldUpgradeStart", "TPM2_FieldUpgradeStart";
    TPM_CC_CLOCK_RATE_ADJUST = 0x00000130, "TPM_CC_ClockRateAdjust", "TPM2_ClockRateAdjust";
    TPM_CC_CREATE_PRIMARY = 0x00000131, "TPM_CC_CreatePrimary", "TPM2_CreatePrimary";
    TPM_CC_NV_GLOBAL_WRITE_LOCK = 0x00000132, "TPM_CC_NV_GlobalWriteLock", "TPM2_NV_GlobalWriteLock";
    TPM_CC_GET_COMMAND_AUDIT_DIGEST = 0x00000133, "TPM_CC_GetCommandAuditDigest", "TPM2_GetCommandAuditDigest";
    TPM_CC_NV_INCREMENT = 0x00000134, "TPM_CC_NV_Increment", "TPM2_NV_Increment";
    TPM_CC_NV_SET_BITS = 0x00000135, "TPM_CC_NV_SetBits", "TPM2_NV_SetBits";
    TPM_CC_NV_EXTEND = 0x00000136, "TPM_CC_NV_Extend", "TPM2_NV_Extend";
    TPM_CC_NV_WRITE = 0x00000137, "TPM_CC_NV_Write", "TPM2_NV_Write";
    TPM_CC_NV_WRITE_LOCK = 0x00000138, "TPM_CC_NV_WriteLock", "TPM2_NV_WriteLock";
    TPM_CC_DICTIONARY_ATTACK_LOCK_RESET = 0x00000139, "TPM_CC_DictionaryAttackLockReset", "TPM2_DictionaryAttackLockReset";
    TPM_CC_DICTIONARY_ATTACK_PARAMETERS = 0x0000013A, "TPM_CC_DictionaryAttackParameters", "TPM2_DictionaryAttackParameters";
    TPM_CC_NV_CHANGE_AUTH = 0x0000013B, "TPM_CC_NV_ChangeAuth", "TPM2_NV_ChangeAuth";
    TPM_CC_PCR_EVENT = 0x0000013C, "TPM_CC_PCR_Event", "TPM2_PCR_Event";
    TPM_CC_PCR_RESET = 0x0000013D, "TPM_CC_PCR_Reset", "TPM2_PCR_Reset";
    TPM_CC_SEQUENCE_COMPLETE = 0x0000013E, "TPM_CC_SequenceCOMPLETE", "TPM2_SequenceComplete";
    TPM_CC_SET_ALGORITHM_SET = 0x0000013F, "TPM_CC_SetAlgorithmSet", "TPM2_SetAlgorithmSet";
    TPM_CC_SET_COMMAND_CODE_AUDIT_STATUS = 0x00000140, "TPM_CC_SetCommandCodeAuditStatus", "TPM2_SetCommandCodeAuditStatus";
    TPM_CC_FIELD_UPGRADE_DATA = 0x00000141, "TPM_CC_FieldUpgradeData", "TPM2_FieldUpgradeData";
    TPM_CC_INCREMENTAL_SELF_TEST = 0x00000142, "TPM_CC_IncrementalSelfTest", "TPM2_IncrementalSelfTest";
    TPM_CC_SELF_TEST = 0x00000143, "TPM_CC_SelfTest", "TPM2_SelfTest";
    TPM_CC_STARTUP = 0x00000144, "TPM_CC_Startup", "TPM2_Startup";
    TPM_CC_SHUTDOWN = 0x00000145, "TPM_CC_Shutdown", "TPM2_Shutdown";
    TPM_CC_STIR_RANDOM = 0x00000146, "TPM_CC_StirRandom", "TPM2_StirRandom";
    TPM_CC_ACTIVATE_CREDENTIAL = 0x00000147, "TPM_CC_ActivateCredential", "TPM2_ActivateCredential";
    TPM_CC_CERTIFY = 0x00000148, "TPM_CC_Certify", "TPM2_Certify";
    TPM_CC_POLICY_NV = 0x00000149, "TPM_CC_PolicyNV", "TPM2_PolicyNV";
    TPM_CC_CERTIFY_CREATION = 0x0000014A, "TPM_CC_CertifyCreation", "TPM2_CertifyCreation";
    TPM_CC_DUPLICATE = 0x0000014B, "TPM_CC_Duplicate", "TPM2_Duplicate";
    TPM_CC_GET_TIME = 0x0000014C, "TPM_CC_GetTime", "TPM2_GetTime";
    TPM_CC_GET_SESSION_AUDIT_DIGEST = 0x0000014D, "TPM_CC_GetSessionAuditDigest", "TPM2_GetSessionAuditDigest";
    TPM_CC_NV_READ = 0x0000014E, "TPM_CC_NV_Read", "TPM2_NV_Read";
    TPM_CC_NV_READ_LOCK = 0x0000014F, "TPM_CC_NV_ReadLock", "TPM2_NV_ReadLock";
    TPM_CC_OBJECT_CHANGE_AUTH = 0x00000150, "TPM_CC_ObjectChangeAuth", "TPM2_ObjectChangeAuth";
    TPM_CC_POLICY_SECRET = 0x00000151, "TPM_CC_PolicySecret", "TPM2_PolicySecret";
    TPM_CC_REWRAP = 0x00000152, "TPM_CC_Rewrap", "TPM2_Rewrap";
    TPM_CC_CREATE = 0x00000153, "TPM_CC_Create", "TPM2_Create";
    TPM_CC_ECDH_Z_GEN = 0x00000154, "TPM_CC_ECDH_ZGen", "TPM2_ECDH_ZGen";
    TPM_CC_HMAC = 0x00000155, "TPM_CC_HMAC", "TPM2_HMAC";
    TPM_CC_IMPORT = 0x00000156, "TPM_CC_Import", "TPM2_Import";
    TPM_CC_LOAD = 0x00000157, "TPM_CC_Load", "TPM2_Load";
    TPM_CC_QUOTE = 0x00000158, "TPM_CC_Quote", "TPM2_Quote";
    TPM_CC_RSA_DECRYPT = 0x00000159, "TPM_CC_RSA_Decrypt", "TPM2_RSA_Decrypt";
    TPM_CC_HMAC_START = 0x0000015B, "TPM_CC_HMAC_Start", "TPM2_HMAC_Start";
    TPM_CC_SEQUENCE_UPDATE = 0x0000015C, "TPM_CC_SequenceUPDATE", "TPM2_SequenceUpdate";
    TPM_CC_SIGN = 0x0000015D, "TPM_CC_Sign", "TPM2_Sign";
    TPM_CC_UNSEAL = 0x0000015E, "TPM_CC_Unseal", "TPM2_Unseal";
    TPM_CC_POLICY_SIGNED = 0x00000160, "TPM_CC_PolicySigned", "TPM2_PolicySigned";
    TPM_CC_CONTEXT_LOAD = 0x00000161, "TPM_CC_ContextLoad", "TPM2_ContextLoad";
    TPM_CC_CONTEXT_SAVE = 0x00000162, "TPM_CC_ContextSave", "TPM2_ContextSave";
    TPM_CC_ECDH_KEY_GEN = 0x00000163, "TPM_CC_ECDH_KeyGen", "TPM2_ECDH_KeyGen";
    TPM_CC_ENCRYPT_DECRYPT = 0x00000164, "TPM_CC_EncryptDecrypt", "TPM2_EncryptDecrypt";
    TPM_CC_FLUSH_CONTEXT = 0x00000165, "TPM_CC_FlushContext", "TPM2_FlushContext";
    TPM_CC_LOAD_EXTERNAL = 0x00000167, "TPM_CC_LoadExternal", "TPM2_LoadExternal";
    TPM_CC_MAKE_CREDENTIAL = 0x00000168, "TPM_CC_MakeCredential", "TPM2_MakeCredential";
    TPM_CC_NV_READ_PUBLIC = 0x00000169, "TPM_CC_NV_ReadPublic", "TPM2_NV_ReadPublic";
    TPM_CC_POLICY_AUTHORIZE = 0x0000016A, "TPM_CC_PolicyAuthorize", "TPM2_PolicyAuthorize";
    TPM_CC_POLICY_AUTH_VALUE = 0x0000016B, "TPM_CC_PolicyAuthValue", "TPM2_PolicyAuthValue";
    TPM_CC_POLICY_COMMAND_CODE = 0x0000016C, "TPM_CC_PolicyCommandCode", "TPM2_PolicyCommandCode";
    TPM_CC_POLICY_COUNTER_TIMER = 0x0000016D, "TPM_CC_PolicyCounterTimer", "TPM2_PolicyCounterTimer";
    TPM_CC_POLICY_CP_HASH = 0x0000016E, "TPM_CC_PolicyCpHash", "TPM2_PolicyCpHash";
    TPM_CC_POLICY_LOCALITY = 0x0000016F, "TPM_CC_PolicyLocality", "TPM2_PolicyLocality";
    TPM_CC_POLICY_NAME_HASH = 0x00000170, "TPM_CC_PolicyNameHash", "TPM2_PolicyNameHash";
    TPM_CC_POLICY_OR = 0x00000171, "TPM_CC_PolicyOR", "TPM2_PolicyOR";
    TPM_CC_POLICY_TICKET = 0x00000172, "TPM_CC_PolicyTicket", "TPM2_PolicyTicket";
    TPM_CC_READ_PUBLIC = 0x00000173, "TPM_CC_ReadPublic", "TPM2_ReadPublic";
    TPM_CC_RSA_ENCRYPT = 0x00000174, "TPM_CC_RSA_Encrypt", "TPM2_RSA_Encrypt";
    TPM_CC_START_AUTH_SESSION = 0x00000176, "TPM_CC_StartAuthSession", "TPM2_StartAuthSession";
    TPM_CC_VERIFY_SIGNATURE = 0x00000177, "TPM_CC_VerifySignature", "TPM2_VerifySignature";
    TPM_CC_ECC_PARAMETERS = 0x00000178, "TPM_CC_ECC_Parameters", "TPM2_ECC_Parameters";
    TPM_CC_FIRMWARE_READ = 0x00000179, "TPM_CC_FirmwareRead", "TPM2_FirmwareRead";
    TPM_CC_GET_CAPABILITY = 0x0000017A, "TPM_CC_GetCapability", "TPM2_GetCapability";
    TPM_CC_GET_RANDOM = 0x0000017B, "TPM_CC_GetRandom", "TPM2_GetRandom";
    TPM_CC_GET_TEST_RESULT = 0x0000017C, "TPM_CC_GetTestResult", "TPM2_GetTestResult";
    TPM_CC_HASH = 0x0000017D, "TPM_CC_Hash", "TPM2_Hash";
    TPM_CC_PCR_READ = 0x0000017E, "TPM_CC_PCR_Read", "TPM2_PCR_Read";
    TPM_CC_POLICY_PCR = 0x0000017F, "TPM_CC_PolicyPCR", "TPM2_PolicyPCR";
    TPM_CC_POLICY_RESTART = 0x00000180, "TPM_CC_PolicyRestart", "TPM2_PolicyRestart";
    TPM_CC_READ_CLOCK = 0x00000181, "TPM_CC_ReadClock", "TPM2_ReadClock";
    TPM_CC_PCR_EXTEND = 0x00000182, "TPM_CC_PCR_Extend", "TPM2_PCR_Extend";
    TPM_CC_PCR_SET_AUTH_VALUE = 0x00000183, "TPM_CC_PCR_SetAuthValue", "TPM2_PCR_SetAuthValue";
    TPM_CC_NV_CERTIFY = 0x00000184, "TPM_CC_NV_Certify", "TPM2_NV_Certify";
    TPM_CC_EVENT_SEQUENCE_COMPLETE = 0x00000185, "TPM_CC_EventSequenceComplete", "TPM2_EventSequenceComplete";
    TPM_CC_HASH_SEQUENCE_START = 0x00000186, "TPM_CC_HashSequenceStart", "TPM2_HashSequenceStart";
    TPM_CC_POLICY_PHYSICAL_PRESENCE = 0x00000187, "TPM_CC_PolicyPhysicalPresence", "TPM2_PolicyPhysicalPresence";
    TPM_CC_POLICY_DUPLICATION_SELECT = 0x00000188, "TPM_CC_PolicyDuplicationSelect", "TPM2_PolicyDuplicationSelect";
    TPM_CC_POLICY_GET_DIGEST = 0x00000189, "TPM_CC_PolicyGetDigest", "TPM2_PolicyGetDigest";
    TPM_CC_TEST_PARMS = 0x0000018A, "TPM_CC_TestParms", "TPM2_TestParms";
    TPM_CC_COMMIT = 0x0000018B, "TPM_CC_Commit", "TPM2_Commit";
    TPM_CC_POLICY_PASSWORD = 0x0000018C, "TPM_CC_PolicyPassword", "TPM2_PolicyPassword";
    TPM_CC_Z_GEN_2_PHASE = 0x0000018D, "TPM_CC_ZGen_2Phase", "TPM2_ZGen_2Phase";
    TPM_CC_EC_EPHEMERAL = 0x0000018E, "TPM_CC_EC_Ephemeral", "TPM2_EC_Ephemeral";
    TPM_CC_POLICY_NV_WRITTEN = 0x0000018F, "TPM_CC_PolicyNvWritten", "TPM2_PolicyNvWritten";
    TPM_CC_POLICY_TEMPLATE = 0x00000190, "TPM_CC_PolicyTemplate", "TPM2_PolicyTemplate";
    TPM_CC_CREATE_LOADED = 0x00000191, "TPM_CC_CreateLoaded", "TPM2_CreateLoaded";
    TPM_CC_POLICY_AUTHORIZE_NV = 0x00000192, "TPM_CC_PolicyAuthorizeNV", "TPM2_PolicyAuthorizeNV";
    TPM_CC_ENCRYPT_DECRYPT2 = 0x00000193, "TPM_CC_EncryptDecrypt2", "TPM2_EncryptDecrypt2";
    TPM_CC_AC_GET_CAPABILITY = 0x00000194, "TPM_CC_AC_GetCapability", "TPM2_AC_GetCapability";
    TPM_CC_AC_SEND = 0x00000195, "TPM_CC_AC_Send", "TPM2_AC_Send";
    TPM_CC_POLICY_AC_SEND_SELECT = 0x00000196, "TPM_CC_Policy_AC_SendSelect", "TPM2_Policy_AC_SendSelect";
    TPM_CC_CERTIFY_X509 = 0x00000197, "TPM_CC_CertifyX509", "TPM2_CertifyX509";
    TPM_CC_ACT_SET_TIMEOUT = 0x00000198, "TPM_CC_ACT_SetTimeout", "TPM2_ACT_SetTimeout";
    TPM_CC_ECC_ENCRYPT = 0x000001C2, "TPM_CC_ECC_Encrypt", "TPM2_ECC_Encrypt";
    TPM_CC_ECC_DECRYPT = 0x000001C3, "TPM_CC_ECC_Decrypt", "TPM2_ECC_Decrypt";
    TPM_CC_VENDOR_TCG_TEST = 0x20000000, "TPM_CC_Vendor_TCG_Test", "TPM2_Vendor_TCG_Test";
    @aliases
    TPM_CC_MAC = TPM_CC_HMAC, "TPM_CC_MAC";
    TPM_CC_MAC_START = TPM_CC_HMAC_START, "TPM_CC_MAC_Start";
}

impl From<u32> for CommandCode {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<CommandCode> for u32 {
    fn from(cc: CommandCode) -> Self {
        cc.0
    }
}

impl std::fmt::Display for CommandCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "TPM_CC(0x{:08X})", self.0),
        }
    }
}

impl std::fmt::Debug for CommandCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CommandCode({self})")
    }
}

impl crate::types::marshal::Encode for CommandCode {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}
