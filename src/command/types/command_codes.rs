//! TPM command codes (TCG TPM 2.0 Library Part 2).

#![allow(
    missing_docs,
    reason = "bulk TPM_CC_* constants mirrored from tss2 headers"
)]

/// TPM_CC_NV_UndefineSpaceSpecial
pub const TPM_CC_NV_UNDEFINE_SPACE_SPECIAL: u32 = 0x0000011F;
/// TPM_CC_EvictControl
pub const TPM_CC_EVICT_CONTROL: u32 = 0x00000120;
/// TPM_CC_HierarchyControl
pub const TPM_CC_HIERARCHY_CONTROL: u32 = 0x00000121;
/// TPM_CC_NV_UndefineSpace
pub const TPM_CC_NV_UNDEFINE_SPACE: u32 = 0x00000122;
/// TPM_CC_ChangeEPS
pub const TPM_CC_CHANGE_EPS: u32 = 0x00000124;
/// TPM_CC_ChangePPS
pub const TPM_CC_CHANGE_PPS: u32 = 0x00000125;
/// TPM_CC_Clear
pub const TPM_CC_CLEAR: u32 = 0x00000126;
/// TPM_CC_ClearControl
pub const TPM_CC_CLEAR_CONTROL: u32 = 0x00000127;
/// TPM_CC_ClockSet
pub const TPM_CC_CLOCK_SET: u32 = 0x00000128;
/// TPM_CC_HierarchyChangeAuth
pub const TPM_CC_HIERARCHY_CHANGE_AUTH: u32 = 0x00000129;
/// TPM_CC_NV_DefineSpace
pub const TPM_CC_NV_DEFINE_SPACE: u32 = 0x0000012A;
/// TPM_CC_PCR_Allocate
pub const TPM_CC_PCR_ALLOCATE: u32 = 0x0000012B;
/// TPM_CC_PCR_SetAuthPolicy
pub const TPM_CC_PCR_SET_AUTH_POLICY: u32 = 0x0000012C;
/// TPM_CC_PP_Commands
pub const TPM_CC_PP_COMMANDS: u32 = 0x0000012D;
/// TPM_CC_SetPrimaryPolicy
pub const TPM_CC_SET_PRIMARY_POLICY: u32 = 0x0000012E;
/// TPM_CC_FieldUpgradeStart
pub const TPM_CC_FIELD_UPGRADE_START: u32 = 0x0000012F;
/// TPM_CC_ClockRateAdjust
pub const TPM_CC_CLOCK_RATE_ADJUST: u32 = 0x00000130;
/// TPM_CC_CreatePrimary
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x00000131;
/// TPM_CC_NV_GlobalWriteLock
pub const TPM_CC_NV_GLOBAL_WRITE_LOCK: u32 = 0x00000132;
/// TPM_CC_GetCommandAuditDigest
pub const TPM_CC_GET_COMMAND_AUDIT_DIGEST: u32 = 0x00000133;
/// TPM_CC_NV_Increment
pub const TPM_CC_NV_INCREMENT: u32 = 0x00000134;
/// TPM_CC_NV_SetBits
pub const TPM_CC_NV_SET_BITS: u32 = 0x00000135;
/// TPM_CC_NV_Extend
pub const TPM_CC_NV_EXTEND: u32 = 0x00000136;
/// TPM_CC_NV_Write
pub const TPM_CC_NV_WRITE: u32 = 0x00000137;
/// TPM_CC_NV_WriteLock
pub const TPM_CC_NV_WRITE_LOCK: u32 = 0x00000138;
/// TPM_CC_DictionaryAttackLockReset
pub const TPM_CC_DICTIONARY_ATTACK_LOCK_RESET: u32 = 0x00000139;
/// TPM_CC_DictionaryAttackParameters
pub const TPM_CC_DICTIONARY_ATTACK_PARAMETERS: u32 = 0x0000013A;
/// TPM_CC_NV_ChangeAuth
pub const TPM_CC_NV_CHANGE_AUTH: u32 = 0x0000013B;
/// TPM_CC_PCR_Event
pub const TPM_CC_PCR_EVENT: u32 = 0x0000013C;
/// TPM_CC_PCR_Reset
pub const TPM_CC_PCR_RESET: u32 = 0x0000013D;
/// TPM_CC_SequenceCOMPLETE
pub const TPM_CC_SEQUENCE_COMPLETE: u32 = 0x0000013E;
/// TPM_CC_SetAlgorithmSet
pub const TPM_CC_SET_ALGORITHM_SET: u32 = 0x0000013F;
/// TPM_CC_SetCommandCodeAuditStatus
pub const TPM_CC_SET_COMMAND_CODE_AUDIT_STATUS: u32 = 0x00000140;
/// TPM_CC_FieldUpgradeData
pub const TPM_CC_FIELD_UPGRADE_DATA: u32 = 0x00000141;
/// TPM_CC_IncrementalSelfTest
pub const TPM_CC_INCREMENTAL_SELF_TEST: u32 = 0x00000142;
/// TPM_CC_SelfTest
pub const TPM_CC_SELF_TEST: u32 = 0x00000143;
/// TPM_CC_Startup
pub const TPM_CC_STARTUP: u32 = 0x00000144;
/// TPM_CC_Shutdown
pub const TPM_CC_SHUTDOWN: u32 = 0x00000145;
/// TPM_CC_StirRandom
pub const TPM_CC_STIR_RANDOM: u32 = 0x00000146;
/// TPM_CC_ActivateCredential
pub const TPM_CC_ACTIVATE_CREDENTIAL: u32 = 0x00000147;
/// TPM_CC_Certify
pub const TPM_CC_CERTIFY: u32 = 0x00000148;
/// TPM_CC_PolicyNV
pub const TPM_CC_POLICY_NV: u32 = 0x00000149;
/// TPM_CC_CertifyCreation
pub const TPM_CC_CERTIFY_CREATION: u32 = 0x0000014A;
/// TPM_CC_Duplicate
pub const TPM_CC_DUPLICATE: u32 = 0x0000014B;
/// TPM_CC_GetTime
pub const TPM_CC_GET_TIME: u32 = 0x0000014C;
/// TPM_CC_GetSessionAuditDigest
pub const TPM_CC_GET_SESSION_AUDIT_DIGEST: u32 = 0x0000014D;
/// TPM_CC_NV_Read
pub const TPM_CC_NV_READ: u32 = 0x0000014E;
/// TPM_CC_NV_ReadLock
pub const TPM_CC_NV_READ_LOCK: u32 = 0x0000014F;
/// TPM_CC_ObjectChangeAuth
pub const TPM_CC_OBJECT_CHANGE_AUTH: u32 = 0x00000150;
/// TPM_CC_PolicySecret
pub const TPM_CC_POLICY_SECRET: u32 = 0x00000151;
/// TPM_CC_Rewrap
pub const TPM_CC_REWRAP: u32 = 0x00000152;
/// TPM_CC_Create
pub const TPM_CC_CREATE: u32 = 0x00000153;
/// TPM_CC_ECDH_ZGen
pub const TPM_CC_ECDH_Z_GEN: u32 = 0x00000154;
/// TPM_CC_HMAC
pub const TPM_CC_HMAC: u32 = 0x00000155;
/// TPM_CC_MAC
pub const TPM_CC_MAC: u32 = 0x00000155;
/// TPM_CC_Import
pub const TPM_CC_IMPORT: u32 = 0x00000156;
/// TPM_CC_Load
pub const TPM_CC_LOAD: u32 = 0x00000157;
/// TPM_CC_Quote
pub const TPM_CC_QUOTE: u32 = 0x00000158;
/// TPM_CC_RSA_Decrypt
pub const TPM_CC_RSA_DECRYPT: u32 = 0x00000159;
/// TPM_CC_HMAC_Start
pub const TPM_CC_HMAC_START: u32 = 0x0000015B;
/// TPM_CC_MAC_Start
pub const TPM_CC_MAC_START: u32 = 0x0000015B;
/// TPM_CC_SequenceUPDATE
pub const TPM_CC_SEQUENCE_UPDATE: u32 = 0x0000015C;
/// TPM_CC_Sign
pub const TPM_CC_SIGN: u32 = 0x0000015D;
/// TPM_CC_Unseal
pub const TPM_CC_UNSEAL: u32 = 0x0000015E;
/// TPM_CC_PolicySigned
pub const TPM_CC_POLICY_SIGNED: u32 = 0x00000160;
/// TPM_CC_ContextLoad
pub const TPM_CC_CONTEXT_LOAD: u32 = 0x00000161;
/// TPM_CC_ContextSave
pub const TPM_CC_CONTEXT_SAVE: u32 = 0x00000162;
/// TPM_CC_ECDH_KeyGen
pub const TPM_CC_ECDH_KEY_GEN: u32 = 0x00000163;
/// TPM_CC_EncryptDecrypt
pub const TPM_CC_ENCRYPT_DECRYPT: u32 = 0x00000164;
/// TPM_CC_FlushContext
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x00000165;
/// TPM_CC_LoadExternal
pub const TPM_CC_LOAD_EXTERNAL: u32 = 0x00000167;
/// TPM_CC_MakeCredential
pub const TPM_CC_MAKE_CREDENTIAL: u32 = 0x00000168;
/// TPM_CC_NV_ReadPublic
pub const TPM_CC_NV_READ_PUBLIC: u32 = 0x00000169;
/// TPM_CC_PolicyAuthorize
pub const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000016A;
/// TPM_CC_PolicyAuthValue
pub const TPM_CC_POLICY_AUTH_VALUE: u32 = 0x0000016B;
/// TPM_CC_PolicyCommandCode
pub const TPM_CC_POLICY_COMMAND_CODE: u32 = 0x0000016C;
/// TPM_CC_PolicyCounterTimer
pub const TPM_CC_POLICY_COUNTER_TIMER: u32 = 0x0000016D;
/// TPM_CC_PolicyCpHash
pub const TPM_CC_POLICY_CP_HASH: u32 = 0x0000016E;
/// TPM_CC_PolicyLocality
pub const TPM_CC_POLICY_LOCALITY: u32 = 0x0000016F;
/// TPM_CC_PolicyNameHash
pub const TPM_CC_POLICY_NAME_HASH: u32 = 0x00000170;
/// TPM_CC_PolicyOR
pub const TPM_CC_POLICY_OR: u32 = 0x00000171;
/// TPM_CC_PolicyTicket
pub const TPM_CC_POLICY_TICKET: u32 = 0x00000172;
/// TPM_CC_ReadPublic
pub const TPM_CC_READ_PUBLIC: u32 = 0x00000173;
/// TPM_CC_RSA_Encrypt
pub const TPM_CC_RSA_ENCRYPT: u32 = 0x00000174;
/// TPM_CC_StartAuthSession
pub const TPM_CC_START_AUTH_SESSION: u32 = 0x00000176;
/// TPM_CC_VerifySignature
pub const TPM_CC_VERIFY_SIGNATURE: u32 = 0x00000177;
/// TPM_CC_ECC_Parameters
pub const TPM_CC_ECC_PARAMETERS: u32 = 0x00000178;
/// TPM_CC_FirmwareRead
pub const TPM_CC_FIRMWARE_READ: u32 = 0x00000179;
/// TPM_CC_GetCapability
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000017A;
/// TPM_CC_GetRandom
pub const TPM_CC_GET_RANDOM: u32 = 0x0000017B;
/// TPM_CC_GetTestResult
pub const TPM_CC_GET_TEST_RESULT: u32 = 0x0000017C;
/// TPM_CC_Hash
pub const TPM_CC_HASH: u32 = 0x0000017D;
/// TPM_CC_PCR_Read
pub const TPM_CC_PCR_READ: u32 = 0x0000017E;
/// TPM_CC_PolicyPCR
pub const TPM_CC_POLICY_PCR: u32 = 0x0000017F;
/// TPM_CC_PolicyRestart
pub const TPM_CC_POLICY_RESTART: u32 = 0x00000180;
/// TPM_CC_ReadClock
pub const TPM_CC_READ_CLOCK: u32 = 0x00000181;
/// TPM_CC_PCR_Extend
pub const TPM_CC_PCR_EXTEND: u32 = 0x00000182;
/// TPM_CC_PCR_SetAuthValue
pub const TPM_CC_PCR_SET_AUTH_VALUE: u32 = 0x00000183;
/// TPM_CC_NV_Certify
pub const TPM_CC_NV_CERTIFY: u32 = 0x00000184;
/// TPM_CC_EventSequenceComplete
pub const TPM_CC_EVENT_SEQUENCE_COMPLETE: u32 = 0x00000185;
/// TPM_CC_HashSequenceStart
pub const TPM_CC_HASH_SEQUENCE_START: u32 = 0x00000186;
/// TPM_CC_PolicyPhysicalPresence
pub const TPM_CC_POLICY_PHYSICAL_PRESENCE: u32 = 0x00000187;
/// TPM_CC_PolicyDuplicationSelect
pub const TPM_CC_POLICY_DUPLICATION_SELECT: u32 = 0x00000188;
/// TPM_CC_PolicyGetDigest
pub const TPM_CC_POLICY_GET_DIGEST: u32 = 0x00000189;
/// TPM_CC_TestParms
pub const TPM_CC_TEST_PARMS: u32 = 0x0000018A;
/// TPM_CC_Commit
pub const TPM_CC_COMMIT: u32 = 0x0000018B;
/// TPM_CC_PolicyPassword
pub const TPM_CC_POLICY_PASSWORD: u32 = 0x0000018C;
/// TPM_CC_ZGen_2Phase
pub const TPM_CC_Z_GEN_2_PHASE: u32 = 0x0000018D;
/// TPM_CC_EC_Ephemeral
pub const TPM_CC_EC_EPHEMERAL: u32 = 0x0000018E;
/// TPM_CC_PolicyNvWritten
pub const TPM_CC_POLICY_NV_WRITTEN: u32 = 0x0000018F;
/// TPM_CC_PolicyTemplate
pub const TPM_CC_POLICY_TEMPLATE: u32 = 0x00000190;
/// TPM_CC_CreateLoaded
pub const TPM_CC_CREATE_LOADED: u32 = 0x00000191;
/// TPM_CC_PolicyAuthorizeNV
pub const TPM_CC_POLICY_AUTHORIZE_NV: u32 = 0x00000192;
/// TPM_CC_EncryptDecrypt2
pub const TPM_CC_ENCRYPT_DECRYPT2: u32 = 0x00000193;
/// TPM_CC_AC_GetCapability
pub const TPM_CC_AC_GET_CAPABILITY: u32 = 0x00000194;
/// TPM_CC_AC_Send
pub const TPM_CC_AC_SEND: u32 = 0x00000195;
/// TPM_CC_Policy_AC_SendSelect
pub const TPM_CC_POLICY_AC_SEND_SELECT: u32 = 0x00000196;
/// TPM_CC_CertifyX509
pub const TPM_CC_CERTIFY_X509: u32 = 0x00000197;
/// TPM_CC_ACT_SetTimeout
pub const TPM_CC_ACT_SET_TIMEOUT: u32 = 0x00000198;
/// TPM_CC_ECC_Encrypt
pub const TPM_CC_ECC_ENCRYPT: u32 = 0x000001C2;
/// TPM_CC_ECC_Decrypt
pub const TPM_CC_ECC_DECRYPT: u32 = 0x000001C3;
/// TPM_CC_Vendor_TCG_Test
pub const TPM_CC_VENDOR_TCG_TEST: u32 = 0x20000000;
