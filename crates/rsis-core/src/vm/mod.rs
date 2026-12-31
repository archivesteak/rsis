//! Pure-Rust RSIS typed stack VM bytecode ISA, binary manifest, and built-in UI string IDs.
//!
//! Compiles cleanly with `default-features = false` with zero `serde` or `thiserror` dependencies.

pub mod isa;
pub mod manifest;
pub mod receipt;
pub mod ui_strings;

pub use isa::{
    BitOp, BuiltinId, CmpOp, CodeTarget, ConstValue, EnvAction, FlagSetMode, HostArity, HostOp,
    HostOpSpec, InstTypePropAction, KnownFolderId, LegacyMigrationPolicy, ListOp, NsDialogOp,
    ReceiptRecordKind, SectionPropAction, StartMenuOp, StrOp, SystemIntrinsicOp, UiCanvasAction,
    UiControlAction, UiWizardButtonAction, UiWizardButtonId, UpgradeMode, UserInfoOp, VmFunction,
    VmInstr, VmModule, WinVerField, BIT_AND, BIT_NOT, BIT_OP_MAX, BIT_OR, BIT_SAR, BIT_SHL,
    BIT_SHR, BIT_XOR, CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE, CMP_OP_MAX, CMP_STREQ,
    CMP_STREQ_CI, CMP_STRICT_EQ, CMP_STRICT_NE, CMP_STRNE, CMP_STRNE_CI, CMP_UGE, CMP_UGT,
    CMP_ULE, CMP_ULT, FUNC_FLAG_THROW_ON_HOST_ERR, LIST_CONTAINS, LIST_JOIN, LIST_LEN,
    LIST_OP_MAX, LIST_POP, LIST_PUSH, MAP_DELETE, MAP_HAS, MAP_KEYS, MAX_CODE_TARGETS_LEN,
    MAX_CONST_POOL_LEN, MAX_CONST_STR_LEN, MAX_FUNCTIONS_LEN, MAX_FUNCTION_CODE_LEN,
    MAX_FUNC_NAME_LEN, STR_CONTAINS, STR_ENDS_WITH, STR_FMT32, STR_FMT64, STR_INDEX_OF, STR_LEN,
    STR_LOWER, STR_OP_MAX, STR_REPLACE, STR_SLICE, STR_SPLIT, STR_STARTS_WITH, STR_TRIM,
    STR_UPPER,
};
pub use manifest::{
    ControlStyleMeta, CustomControlLayout, ImageFit, LicenseBody, ManifestBgGradient,
    ManifestInstallColors, ManifestInstallDirReg, ManifestLanguage, ManifestMui2Meta,
    ManifestMui2PageMeta, ManifestPage, ManifestSection, ManifestUpgradePlan, RsisManifest,
    StringTemplate, TemplatePart, UiBackdrop, UiColorScheme, UiCornerPreference,
    UninstallerPayload, MANIFEST_TLV_TAG_IDENTITY, MANIFEST_TLV_TAG_UI_V2,
    MANIFEST_TLV_TAG_UPGRADE_PLANS,
};
pub use receipt::{
    parse_receipt_footer, resolve_concrete_reg_root, ReceiptEnvRemoval, RsisInstallReceipt,
    MAX_RECEIPT_BYTES, RECEIPT_FLAG_CUSTOM_UNINSTALL, RECEIPT_FLAG_DELETE_INSTDIR,
    RECEIPT_FOOTER_MAGIC, RECEIPT_FOOTER_SIZE, RECEIPT_MAGIC, RECEIPT_MAGIC_V1, RECEIPT_REC_DIR,
    RECEIPT_REC_ENV, RECEIPT_REC_FILE, RECEIPT_REC_INI, RECEIPT_REC_REG_KEY_IF_EMPTY,
    RECEIPT_REC_REG_VALUE, RECEIPT_REC_SHORTCUT, RECEIPT_REC_UNINSTALLER, RECEIPT_TLV_TAG_APP_ID,
    UPGRADE_MODE_IN_PLACE, UPGRADE_MODE_NONE, UPGRADE_MODE_REINSTALL,
};
pub use ui_strings::{UiStringId, DEFAULT_BRANDING_VERSION, UI_STRING_COUNT};
