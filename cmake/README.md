# RSIS CMake Integration

RSIS ships three CMake modules in this directory so C and C++ projects can build Windows installers **100% in pure CMake** (no `.toml`, `.ts`, `.nsi`, or custom C++ installer code required) — or wrap existing specs and CPack install trees.

| Module | Purpose |
| :--- | :--- |
| `RsisConfig.cmake` | Entry point: locates `RSIS_EXECUTABLE`, provides `rsis_add_installer(...)`, and automatically includes `RsisDsl.cmake`. |
| `RsisDsl.cmake` | Full pure-CMake installer & scripting DSL targeting `rsis-sdk/v1` (requires CMake 3.19+ for `string(JSON)`). |
| `RsisCPack.cmake` | CPack External Generator (`1.0`) integration via `rsis_configure_cpack(...)`. |

## Quick Start: Pure-CMake DSL (`RsisDsl.cmake`)

By default, RSIS renders classic native Win32 MUI2 dialogs with exact NSIS visual parity. For per-user installs (`EXECUTION_LEVEL user`), install under `$LOCALAPPDATA` (use `EXECUTION_LEVEL admin` if installing under `$PROGRAMFILES64`):

```cmake
cmake_minimum_required(VERSION 3.20)
project(HelloCpp VERSION 1.0.0 LANGUAGES CXX)

add_executable(hello_cpp src/main.cpp)

include("${RSIS_CMAKE_DIR}/RsisConfig.cmake")

rsis_installer_begin(hello_cpp_installer
    NAME "Hello C++"
    ID "com.example.hello-cpp"
    VERSION "${PROJECT_VERSION}"
    PUBLISHER "Example Corp"
    INSTALL_DIR "$LOCALAPPDATA\\HelloCpp"
    ARCH x64
    OUTPUT "${CMAKE_BINARY_DIR}/HelloCpp-$<CONFIG>-setup.exe"
)

rsis_installer_compression(hello_cpp_installer CODEC zstd LEVEL 6 SOLID)

rsis_installer_pe(hello_cpp_installer
    EXECUTION_LEVEL user
    DPI_AWARE perMonitor
    LONG_PATH_AWARE true
    PRODUCT_NAME "Hello C++"
    PRODUCT_VERSION "${PROJECT_VERSION}"
    COMPANY_NAME "Example Corp"
)

rsis_installer_ui(hello_cpp_installer
    THEME mui2
    WELCOME_TITLE "Welcome to Hello C++"
    FINISH_TITLE "Installation Complete"
    FINISH_RUN "$INSTDIR\\hello_cpp.exe"
)

rsis_installer_arp(hello_cpp_installer ENABLED ON DISPLAY_NAME "Hello C++" NO_MODIFY ON)
rsis_installer_upgrade(hello_cpp_installer MODE inPlace VERIFY_PUBLISHER ON ON_FAILURE prompt)

rsis_script_begin(setup_steps)
rsis_script_create_dir(setup_steps "$INSTDIR\\data")
rsis_script_ini_write(setup_steps "$INSTDIR\\config.ini" "app" "version" "${PROJECT_VERSION}")
rsis_script_detail_print(setup_steps "Configured Hello C++ at $INSTDIR")

rsis_installer_section(hello_cpp_installer "Core"
    ID core
    READ_ONLY
    SCRIPT_STEPS "${setup_steps}"
)
rsis_installer_target(hello_cpp_installer hello_cpp SECTION core)
rsis_installer_shortcut(hello_cpp_installer
    SECTION core
    LINK "$SMPROGRAMS\\Hello C++\\Hello C++.lnk"
    TARGET "$INSTDIR\\hello_cpp.exe"
)

rsis_script_begin(uninst_steps)
rsis_script_delete_file(uninst_steps "$INSTDIR\\config.ini")
rsis_script_rmdir(uninst_steps "$INSTDIR\\data" RECURSIVE)

rsis_installer_uninstall(hello_cpp_installer
    ENABLED ON
    AUTO_UNINSTALL ON
    FILENAME "uninstall.exe"
    SCRIPT_STEPS "${uninst_steps}"
)

rsis_installer_end(hello_cpp_installer)
```

### Optional: Opt-In Modern DWM Styling & Direct2D Custom Screens

If you want to opt in to Windows 11 dark mode, Mica backdrop, rounded corners, or custom Direct2D canvas screens instead of the classic Win32 default:

```cmake
rsis_installer_ui(hello_cpp_installer
    THEME mui2
    COLOR_SCHEME dark
    BACKDROP mica
    CORNER_PREFERENCE round
    ACCENT_COLOR 0x3B82F6
)
```

Build and validate:

```sh
cmake -S . -B build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DRSIS_EXECUTABLE=/path/to/rsis.exe
cmake --build build --target hello_cpp_installer_validate
cmake --build build --target hello_cpp_installer
```

`rsis_installer_end(<target>)` generates `rsis_<target>_sdk_$<CONFIG>.json` via `file(GENERATE ...)` so generator expressions (`$<CONFIG>`, `$<TARGET_FILE:...>`, `$<TARGET_FILE_NAME:...>`) resolve cleanly on both single-config and multi-config generators. All `RsisDsl.cmake`, `RsisConfig.cmake`, and `RsisCPack.cmake` functions fail fast on unknown/misspelled keywords, and `autoUninstall` defaults to `ON` consistently across `rsis_installer_begin` and `rsis_add_installer` (pass `NO_AUTO_UNINSTALL` to opt out).

## Pure-CMake DSL Reference

### Installer & Metadata
- `rsis_installer_begin(<target> NAME ... [NAME_DA ...] [ID ...] [VERSION ...] [PUBLISHER ...] [DESCRIPTION ...] [INSTALL_DIR ...] [INSTALL_DIR_AUTO_APPEND ...] [ARCH ...] [OUTPUT ...] [BASE_DIR ...] [STUB_DIR ...] [DIRS ...] [AUTO_UNINSTALL|NO_AUTO_UNINSTALL] [AUTO_CLOSE] [ALLOW_ROOT_DIR] [SILENT_INSTALL ...] [SILENT_UNINSTALL ...] [SHOW_INST_DETAILS ...] [SHOW_UNINST_DETAILS ...] [FILE_BUF_SIZE_MB ...] [SOURCE_DATE_EPOCH ...] [REPRODUCIBLE] [WARNINGS_AS_ERRORS] [ALL] [DEPENDS ...] [EXTRA_ARGS ...])`
- `rsis_installer_compression(<target> [CODEC|COMPRESSION zstd|lzma|none] [LEVEL <n>] [SOLID|NO_SOLID] [DICT_SIZE_MB <n>])`
- `rsis_installer_pe(<target> [EXECUTION_LEVEL none|user|highest|admin] [DPI_AWARE ...] [LONG_PATH_AWARE ...] [ICON ...] [UNINSTALL_ICON ...] [BRANDING ...] [CRC_CHECK on|off|force] [ALLOW_SKIP_FILES ON|OFF] [PRODUCT_VERSION ...] [FILE_VERSION ...] [COMPANY_NAME ...] [COPYRIGHT ...] [FILE_DESCRIPTION ...] [PRODUCT_NAME ...])`
- `rsis_installer_ui(<target> [THEME classic|mui2|silent] [COLOR_SCHEME light|dark|system] [BACKDROP none|mica|micaAlt|acrylic] [CORNER_PREFERENCE default|round|roundSmall|square] [ACCENT_COLOR <int|0xRRGGBB|#RRGGBB>] [WINDOW_SIZE <w> <h>] [RESIZABLE] [HEADER_BITMAP ...] [WELCOME_BITMAP ...] [WELCOME_TITLE ...] [WELCOME_TEXT ...] [LICENSE_FILE|LICENSE ...] [LICENSE_TEXT ...] [START_MENU_FOLDER ...] [FINISH_TITLE ...] [FINISH_TEXT ...] [FINISH_RUN ...] [FINISH_README ...])`
- `rsis_installer_arp(<target> [ENABLED ON|OFF] [REGISTRY_ROOT ...] [REGISTRY_KEY ...] [DISPLAY_NAME ...] [DISPLAY_VERSION ...] [PUBLISHER ...] [URL_INFO_ABOUT ...] [HELP_LINK ...] [CONTACT ...] [NO_MODIFY ON|OFF] [NO_REPAIR ON|OFF])`
- `rsis_installer_upgrade(<target> [MODE none|reinstall|inPlace] [VERIFY_PUBLISHER ON|OFF] [ON_FAILURE prompt|abort|ignore] [ALLOW_DOWNGRADE] [LEGACY_MIGRATION auto|block|prompt|allow] [VERIFY_TARGET ...] [CLOSE_PROCESSES ...] [AUTHORIZED_KEYS ...])`
- `rsis_installer_uninstall(<target> [ENABLED ON|OFF] [AUTO_UNINSTALL ON|OFF] [FILENAME ...] [PAYLOAD compact|standalone] [DELETE_INSTALL_DIR ON|OFF] [SCRIPT_STEPS <json> | SCRIPT_CODE <code>] [BINDINGS_JSON <json>])`
- `rsis_installer_variable(<target> <name> <default_value>)`
- `rsis_installer_language(<target> <lang_id> [NAME ...] [FONT_NAME ...] [FONT_SIZE <pt>] [RTL] [FILE ...])`
- `rsis_installer_lang_string(<target> <name> <lang_id> <text>)`
- `rsis_installer_install_type(<target> <display_name>)`

### Payload & System Integration
- `rsis_installer_section(<target> <name> [ID ...] [DESCRIPTION ...] [READ_ONLY] [OPTIONAL] [BOLD] [HIDDEN] [INSTALL_TYPES ...] [TARGETS ...] [FILES ...] [DIRS ...] [SCRIPT_STEPS <json> | SCRIPT_CODE <code>] [BINDINGS_JSON <json>])`
- `rsis_installer_file(<target> [SECTION <id_or_name>] [SOURCE <path> | INLINE_TEXT <text> | INLINE_BASE64 <b64> | INLINE_BYTES <b0> <b1> ...] DEST <dest> [OVERWRITE ...] [NO_COMPRESS] [RESERVE] [COMPRESS_LEVEL <n>])`
- `rsis_installer_dir(<target> <dir> [SECTION <id_or_name>])`
- `rsis_installer_steps(<target> [SCRIPT_STEPS <json> | SCRIPT_CODE <code>] [BINDINGS_JSON <json>])`
- `rsis_installer_target(<target> <cmake_target> [SECTION <id_or_name>] [DEST_DIR <dir>])`
- `rsis_installer_files_glob(<target> BASE_DIR <dir> [INCLUDE ...] [EXCLUDE ...] [DEST_DIR <dir>] [SECTION <id_or_name>] [NO_FAIL_IF_EMPTY] [NO_COMPRESS] [OVERWRITE ...])`
- `rsis_installer_shortcut(<target> LINK <lnk> TARGET <exe> [SECTION <id_or_name>] [PARAMETERS ...] [ICON_FILE ...] [DESCRIPTION ...])`
- `rsis_installer_registry(<target> ROOT <hive> SUBKEY <key> NAME <name> VALUE <val> [KIND sz|expandSz|dword|qword] [SECTION <id_or_name>])`
- `rsis_installer_ini(<target> FILE <path> INI_SECTION <sec> KEY <k> VALUE <v> [SECTION <id_or_name>])`
- `rsis_installer_env(<target> NAME <var> VALUE <val> [SCOPE user|machine] [APPEND_PATH] [PREPEND_PATH] [SECTION <id_or_name>])`

### Custom Screens, Functions, Callbacks & Finalization
- `rsis_installer_page(<target> KIND <kind> [CAPTION ...] [HEADER_TITLE ...] [HEADER_SUBTITLE ...] [FULL_WINDOW] [CONTROLS_JSON <json>] [LAYOUT_JSON <json>] [ON_CREATE_STEPS <json> | ON_CREATE_CODE <code>] [ON_SHOW_STEPS <json> | ON_SHOW_CODE <code>] [ON_LEAVE_STEPS <json> | ON_LEAVE_CODE <code>])`
- `rsis_installer_function(<target> <name> [UNINSTALL] [PARAMS ...] [SCRIPT_STEPS <json> | SCRIPT_CODE <code>] [BINDINGS_JSON <json>])`
- `rsis_installer_callback(<target> <onInit|onInstSuccess|onInstFailed|onUserAbort|onGuiInit|onGuiEnd|...> [SCRIPT_STEPS <json> | SCRIPT_CODE <code> | FUNC_NAME <fn>] [BINDINGS_JSON <json>])`
- `rsis_installer_uninstall_callback(<target> <slot> [SCRIPT_STEPS <json> | SCRIPT_CODE <code> | FUNC_NAME <fn>] [BINDINGS_JSON <json>])`
- `rsis_installer_end(<target>)` — writes `rsis_<target>_sdk_$<CONFIG>.json` and registers `<target>`, `<target>_validate`, `<target>_dump_ir`, and `<target>_doctor`.

> **Note:** Whenever any `rsis_installer_page(...)` is added, `ui.pages` replaces default wizard page synthesis. Always include an `instFiles` page so installer sections execute.

### Structured Script Step Builders (`Stmt[]`)
- `rsis_script_begin(<var>)`
- `rsis_script_detail_print(<var> <template>)`
- `rsis_script_create_dir(<var> <template>)`
- `rsis_script_delete_file(<var> <template> [REBOOT_OK])`
- `rsis_script_rmdir(<var> <template> [RECURSIVE] [REBOOT_OK])`
- `rsis_script_write_text_file(<var> <path_template> <content_template>)`
- `rsis_script_reg_write(<var> <root> <subkey> <name> <value> [KIND sz|dword|expandSz|qword])`
- `rsis_script_ini_write(<var> <file> <section> <key> <value>)`
- `rsis_script_env_set(<var> <name> <value> [SCOPE user|machine])`
- `rsis_script_env_path_add(<var> <dir> [SCOPE user|machine] [PREPEND])`
- `rsis_script_exec(<var> <command> [NO_WAIT] [EXIT_CODE_VAR <var_name>])`
- `rsis_script_process_kill(<var> <proc_name>)`
- `rsis_script_sleep(<var> <ms>)`
- `rsis_script_abort(<var> [MESSAGE <msg>])`
- `rsis_script_if_admin(<var> THEN_STEPS <json> [ELSE_STEPS <json>])`
- `rsis_script_if_file_exists(<var> <path_template> THEN_STEPS <json> [ELSE_STEPS <json>])`
- `rsis_script_write_uninstaller(<var> <path_template>)`

Use CMake bracket strings (`[[ ... ]]`) with `SCRIPT_CODE` / `ON_SHOW_CODE` / `ON_CREATE_CODE` / `ON_LEAVE_CODE` to embed portable `$script` snippets (including `ctx.ui.canvas.*` and `ctx.ui.setControl(...)`) without escaping quotes, semicolons, or `${...}`.

## Legacy TOML Spec & External Spec Mode (`rsis_add_installer`)

```cmake
include("${RSIS_CMAKE_DIR}/RsisConfig.cmake")
rsis_add_installer(my_installer
    NAME "My App"
    TARGETS my_app
    OUTPUT "${CMAKE_BINARY_DIR}/MyApp-$<CONFIG>-setup.exe"
)
```

Or pass `SPEC path/to/installer.toml` (or `.ts` / `.nsi`).

## CPack External Generator (`RsisCPack.cmake`)

```cmake
include("${RSIS_CMAKE_DIR}/RsisCPack.cmake")
rsis_configure_cpack(
    MERGE_SPEC "${CMAKE_CURRENT_SOURCE_DIR}/overlay.toml"
    ARCH x64
)
include(CPack)
```
