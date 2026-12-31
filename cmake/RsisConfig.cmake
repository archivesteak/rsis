# RsisConfig.cmake — CMake integration for building Windows installers with RSIS.
#
# Usage:
#   find_package(Rsis REQUIRED) # or include(/path/to/RsisConfig.cmake)
#   rsis_add_installer(my_installer
#       NAME "My App"
#       VERSION "${PROJECT_VERSION}"
#       PUBLISHER "Acme Corp"
#       INSTALL_DIR "$PROGRAMFILES64\\My App"
#       ARCH x64
#       COMPRESSION zstd
#       OUTPUT "${CMAKE_BINARY_DIR}/MyApp-$<CONFIG>-setup.exe"
#       TARGETS my_app
#       FILES
#           "${CMAKE_SOURCE_DIR}/README.md=$INSTDIR\\README.md"
#       BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}"
#       DEPENDS my_app
#   )
#
# Or pass an existing TOML, TypeScript, or NSIS spec/script file:
#   rsis_add_installer(my_installer
#       SPEC "${CMAKE_CURRENT_SOURCE_DIR}/installer.toml" # or installer.ts / installer.nsi
#       OUTPUT "${CMAKE_BINARY_DIR}/MyApp-$<CONFIG>-setup.exe"
#       DEPENDS my_app
#   )

include_guard(GLOBAL)

if(NOT RSIS_EXECUTABLE)
    if(DEFINED ENV{RSIS_BIN} AND NOT "$ENV{RSIS_BIN}" STREQUAL "")
        set(_rsis_env_bin "$ENV{RSIS_BIN}")
        string(STRIP "${_rsis_env_bin}" _rsis_env_bin)
        if(NOT "${_rsis_env_bin}" STREQUAL "")
            set(RSIS_EXECUTABLE "${_rsis_env_bin}" CACHE FILEPATH "Path to the RSIS installer compiler executable" FORCE)
        endif()
    elseif(DEFINED ENV{RSIS_EXECUTABLE} AND NOT "$ENV{RSIS_EXECUTABLE}" STREQUAL "")
        set(_rsis_env_exe "$ENV{RSIS_EXECUTABLE}")
        string(STRIP "${_rsis_env_exe}" _rsis_env_exe)
        if(NOT "${_rsis_env_exe}" STREQUAL "")
            set(RSIS_EXECUTABLE "${_rsis_env_exe}" CACHE FILEPATH "Path to the RSIS installer compiler executable" FORCE)
        endif()
    endif()
endif()

find_program(RSIS_EXECUTABLE
    NAMES rsis rsis.exe
    HINTS
        "${RSIS_ROOT}"
        "${RSIS_ROOT}/bin"
        "$ENV{RSIS_ROOT}"
        "$ENV{RSIS_ROOT}/bin"
        "$ENV{CARGO_HOME}/bin"
    DOC "Path to the RSIS installer compiler executable"
)

if(NOT RSIS_EXECUTABLE)
    message(STATUS "RsisConfig: 'rsis' executable not found yet; set RSIS_EXECUTABLE before building installer targets.")
endif()

# Helper: Escape literal `$<` so `file(GENERATE ...)` emits literal text rather than
# evaluating CMake generator expressions.
function(_rsis_genex_escape out_var input_str)
    string(REPLACE "$<" "$<1:$><" _val "${input_str}")
    set(${out_var} "${_val}" PARENT_SCOPE)
endfunction()

# Helper: TOML-escape a basic string safely (including all ASCII control chars 0x01..0x1F).
function(_rsis_toml_escape out_var input_str)
    set(_val "${input_str}")
    string(ASCII 8 _bs)
    string(ASCII 12 _ff)
    string(REPLACE "\\" "\\\\" _val "${_val}")
    string(REPLACE "\"" "\\\"" _val "${_val}")
    string(REPLACE "\n" "\\n" _val "${_val}")
    string(REPLACE "\r" "\\r" _val "${_val}")
    string(REPLACE "\t" "\\t" _val "${_val}")
    string(REPLACE "${_bs}" "\\b" _val "${_val}")
    string(REPLACE "${_ff}" "\\f" _val "${_val}")
    foreach(_code 1 2 3 4 5 6 7 11 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31)
        string(ASCII ${_code} _ch)
        math(EXPR _hex "${_code}" OUTPUT_FORMAT HEXADECIMAL)
        string(REPLACE "0x" "" _hex "${_hex}")
        string(LENGTH "${_hex}" _hex_len)
        if(_hex_len EQUAL 1)
            set(_hex "0${_hex}")
        endif()
        string(REPLACE "${_ch}" "\\u00${_hex}" _val "${_val}")
    endforeach()
    set(${out_var} "${_val}" PARENT_SCOPE)
endfunction()

# Helper: TOML-escape AND neutralize `$<` for literal strings passed to `file(GENERATE ...)`.
function(_rsis_toml_escape_literal out_var input_str)
    _rsis_toml_escape(_escaped "${input_str}")
    _rsis_genex_escape(_safe "${_escaped}")
    set(${out_var} "${_safe}" PARENT_SCOPE)
endfunction()

# Helper: Resolve a non-genex path relative to `base_dir` and append to `dep_list_var` if it exists.
function(_rsis_add_file_depend dep_list_var raw_path base_dir)
    if("${raw_path}" STREQUAL "" OR raw_path MATCHES "\\$<")
        return()
    endif()
    if(IS_ABSOLUTE "${raw_path}")
        set(_resolved "${raw_path}")
    else()
        set(_resolved "${base_dir}/${raw_path}")
    endif()
    if(EXISTS "${_resolved}")
        list(APPEND ${dep_list_var} "${_resolved}")
        set(${dep_list_var} "${${dep_list_var}}" PARENT_SCOPE)
    endif()
endfunction()

# rsis_add_installer(<target> ...)
#
# Creates a custom build target that generates a per-configuration RSIS TOML spec
# (via `file(GENERATE OUTPUT ...)` so both single-config and multi-config generators
# like Visual Studio / Ninja Multi-Config resolve `$<CONFIG>` and `$<TARGET_FILE:...>`
# accurately) and invokes `${RSIS_EXECUTABLE} build`.
function(rsis_add_installer target_name)
    set(_options SOLID AUTO_UNINSTALL NO_AUTO_UNINSTALL ALL)
    set(_one_value_args
        SPEC
        NAME
        VERSION
        PUBLISHER
        DESCRIPTION
        INSTALL_DIR
        OUTPUT
        ARCH
        COMPRESSION
        CODEC
        LEVEL
        UI_THEME
        ICON
        LICENSE
        LICENSE_FILE
        BASE_DIR
        STUB_DIR
    )
    set(_multi_value_args
        TARGETS
        FILES
        EXTRA_ARGS
        DEPENDS
    )
    cmake_parse_arguments(PARSE_ARGV 1 RSIS "${_options}" "${_one_value_args}" "${_multi_value_args}")
    if(RSIS_UNPARSED_ARGUMENTS)
        message(FATAL_ERROR "rsis_add_installer(${target_name}): unrecognized argument(s): ${RSIS_UNPARSED_ARGUMENTS}")
    endif()

    if(DEFINED RSIS_CODEC AND NOT "${RSIS_CODEC}" STREQUAL "")
        if(DEFINED RSIS_COMPRESSION AND NOT "${RSIS_COMPRESSION}" STREQUAL "")
            message(FATAL_ERROR "rsis_add_installer(${target_name}): pass COMPRESSION or CODEC, not both.")
        endif()
        set(RSIS_COMPRESSION "${RSIS_CODEC}")
    endif()
    if(DEFINED RSIS_LICENSE_FILE AND NOT "${RSIS_LICENSE_FILE}" STREQUAL "")
        if(DEFINED RSIS_LICENSE AND NOT "${RSIS_LICENSE}" STREQUAL "")
            message(FATAL_ERROR "rsis_add_installer(${target_name}): pass LICENSE or LICENSE_FILE, not both.")
        endif()
        set(RSIS_LICENSE "${RSIS_LICENSE_FILE}")
    endif()
    if(RSIS_AUTO_UNINSTALL AND RSIS_NO_AUTO_UNINSTALL)
        message(FATAL_ERROR "rsis_add_installer(${target_name}): pass AUTO_UNINSTALL or NO_AUTO_UNINSTALL, not both.")
    endif()

    if(NOT RSIS_EXECUTABLE)
        message(FATAL_ERROR "rsis_add_installer(${target_name}): RSIS_EXECUTABLE is not set and 'rsis' was not found on PATH.")
    endif()

    if(RSIS_SPEC)
        set(_spec_conflicts)
        foreach(_opt IN ITEMS NAME VERSION PUBLISHER DESCRIPTION INSTALL_DIR UI_THEME ICON LICENSE TARGETS FILES)
            if(DEFINED "RSIS_${_opt}" AND NOT "${RSIS_${_opt}}" STREQUAL "")
                list(APPEND _spec_conflicts "${_opt}")
            endif()
        endforeach()
        if(RSIS_AUTO_UNINSTALL)
            list(APPEND _spec_conflicts "AUTO_UNINSTALL")
        endif()
        if(RSIS_NO_AUTO_UNINSTALL)
            list(APPEND _spec_conflicts "NO_AUTO_UNINSTALL")
        endif()
        if(_spec_conflicts)
            string(JOIN ", " _conflicts_str ${_spec_conflicts})
            message(FATAL_ERROR
                "rsis_add_installer(${target_name}): SPEC cannot be combined with inline spec options (${_conflicts_str}); "
                "configure those fields inside '${RSIS_SPEC}' or omit SPEC."
            )
        endif()
    endif()

    if(NOT RSIS_NAME)
        set(RSIS_NAME "${PROJECT_NAME}")
    endif()
    if(NOT RSIS_NAME)
        set(RSIS_NAME "${target_name}")
    endif()

    if(NOT RSIS_VERSION AND DEFINED PROJECT_VERSION AND NOT "${PROJECT_VERSION}" STREQUAL "")
        set(RSIS_VERSION "${PROJECT_VERSION}")
    endif()

    set(_explicit_arch "${RSIS_ARCH}")
    set(_explicit_compression "${RSIS_COMPRESSION}")

    if(NOT RSIS_ARCH)
        if(CMAKE_SIZEOF_VOID_P EQUAL 4)
            set(RSIS_ARCH "x86")
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|aarch64|arm64)$")
            set(RSIS_ARCH "arm64")
        else()
            set(RSIS_ARCH "x64")
        endif()
    endif()

    if(NOT RSIS_COMPRESSION)
        set(RSIS_COMPRESSION "zstd")
    endif()

    if(NOT RSIS_UI_THEME)
        set(RSIS_UI_THEME "mui2")
    endif()

    if(NOT RSIS_BASE_DIR)
        set(RSIS_BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()

    # Handle single-config and multi-config output paths cleanly using $<CONFIG>.
    if(NOT RSIS_OUTPUT)
        get_property(_is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
        if(_is_multi_config)
            set(RSIS_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>/${target_name}-setup.exe")
        else()
            set(RSIS_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${target_name}-setup.exe")
        endif()
    endif()

    set(_cmd_args)
    if(RSIS_STUB_DIR)
        list(APPEND _cmd_args "--stub-dir" "${RSIS_STUB_DIR}")
    endif()
    if(RSIS_SPEC)
        if(_explicit_arch)
            list(APPEND _cmd_args "--arch" "${_explicit_arch}")
        endif()
        if(_explicit_compression)
            list(APPEND _cmd_args "--compressor" "${_explicit_compression}")
        endif()
        if(DEFINED RSIS_LEVEL AND NOT "${RSIS_LEVEL}" STREQUAL "")
            if(NOT RSIS_LEVEL MATCHES "^(0|[1-9][0-9]*)$")
                message(FATAL_ERROR "rsis_add_installer(${target_name}): LEVEL must be a non-negative integer without leading zeros, got '${RSIS_LEVEL}'.")
            endif()
            list(APPEND _cmd_args "--level" "${RSIS_LEVEL}")
        endif()
        if(RSIS_SOLID)
            list(APPEND _cmd_args "--solid")
        endif()
    endif()
    if(RSIS_EXTRA_ARGS)
        list(APPEND _cmd_args ${RSIS_EXTRA_ARGS})
    endif()

    set(_all_depends ${RSIS_DEPENDS} ${RSIS_TARGETS})

    if(RSIS_SPEC)
        # External user-authored .toml / .ts / .nsi spec mode.
        set(_spec_input "${RSIS_SPEC}")
        list(APPEND _all_depends "${_spec_input}")

        set(_build_cmd
            "${RSIS_EXECUTABLE}" build "${_spec_input}"
            "--out" "${RSIS_OUTPUT}"
            "--base-dir" "${RSIS_BASE_DIR}"
            ${_cmd_args}
        )
    else()
        # Generate a deterministic per-config TOML spec via file(GENERATE) so generator
        # expressions like $<TARGET_FILE:...> and $<CONFIG> expand per build configuration.
        get_property(_is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
        if(_is_multi_config)
            set(_gen_spec "${CMAKE_CURRENT_BINARY_DIR}/rsis_${target_name}_$<CONFIG>.toml")
        else()
            set(_gen_spec "${CMAKE_CURRENT_BINARY_DIR}/rsis_${target_name}.toml")
        endif()

        _rsis_toml_escape_literal(_t_name "${RSIS_NAME}")
        _rsis_toml_escape(_t_out "${RSIS_OUTPUT}")
        _rsis_toml_escape_literal(_t_base "${RSIS_BASE_DIR}")
        _rsis_toml_escape_literal(_t_arch "${RSIS_ARCH}")
        _rsis_toml_escape_literal(_t_codec "${RSIS_COMPRESSION}")
        _rsis_toml_escape_literal(_t_theme "${RSIS_UI_THEME}")

        if(RSIS_SOLID)
            set(_t_solid "true")
        else()
            set(_t_solid "false")
        endif()

        if(RSIS_NO_AUTO_UNINSTALL)
            set(_t_auto_uninst "false")
        else()
            set(_t_auto_uninst "true")
        endif()

        set(_toml "# Generated by RsisConfig.cmake — do not edit manually.\n")
        string(APPEND _toml "schemaVersion = 1\n")
        string(APPEND _toml "name = \"${_t_name}\"\n")
        if(RSIS_VERSION)
            _rsis_toml_escape_literal(_t_ver "${RSIS_VERSION}")
            string(APPEND _toml "version = \"${_t_ver}\"\n")
        endif()
        if(RSIS_PUBLISHER)
            _rsis_toml_escape_literal(_t_pub "${RSIS_PUBLISHER}")
            string(APPEND _toml "publisher = \"${_t_pub}\"\n")
        endif()
        if(RSIS_DESCRIPTION)
            _rsis_toml_escape_literal(_t_desc "${RSIS_DESCRIPTION}")
            string(APPEND _toml "description = \"${_t_desc}\"\n")
        endif()
        if(RSIS_INSTALL_DIR)
            _rsis_toml_escape_literal(_t_instdir "${RSIS_INSTALL_DIR}")
            string(APPEND _toml "installDir = \"${_t_instdir}\"\n")
        endif()
        string(APPEND _toml "outFile = \"${_t_out}\"\n")
        string(APPEND _toml "baseDir = \"${_t_base}\"\n")
        string(APPEND _toml "arch = \"${_t_arch}\"\n")
        string(APPEND _toml "autoUninstall = ${_t_auto_uninst}\n")

        # Compression table
        string(APPEND _toml "\n[compression]\n")
        string(APPEND _toml "codec = \"${_t_codec}\"\n")
        if(DEFINED RSIS_LEVEL AND NOT "${RSIS_LEVEL}" STREQUAL "")
            if(NOT RSIS_LEVEL MATCHES "^(0|[1-9][0-9]*)$")
                message(FATAL_ERROR "rsis_add_installer(${target_name}): LEVEL must be a non-negative integer without leading zeros, got '${RSIS_LEVEL}'.")
            endif()
            string(APPEND _toml "level = ${RSIS_LEVEL}\n")
        endif()
        string(APPEND _toml "solid = ${_t_solid}\n")

        # PE table
        if(RSIS_ICON)
            _rsis_toml_escape_literal(_t_icon "${RSIS_ICON}")
            string(APPEND _toml "\n[pe]\n")
            string(APPEND _toml "icon = \"${_t_icon}\"\n")
            _rsis_add_file_depend(_all_depends "${RSIS_ICON}" "${RSIS_BASE_DIR}")
        endif()

        # UI table
        string(APPEND _toml "\n[ui]\n")
        string(APPEND _toml "theme = \"${_t_theme}\"\n")
        if(RSIS_LICENSE)
            _rsis_toml_escape_literal(_t_lic "${RSIS_LICENSE}")
            string(APPEND _toml "\n[ui.license]\n")
            string(APPEND _toml "file = \"${_t_lic}\"\n")
            _rsis_add_file_depend(_all_depends "${RSIS_LICENSE}" "${RSIS_BASE_DIR}")
        endif()

        # Files array of tables from TARGETS and FILES ("src=dest" or "src")
        foreach(_tgt IN LISTS RSIS_TARGETS)
            string(APPEND _toml "\n[[files]]\n")
            string(APPEND _toml "source = \"$<TARGET_FILE:${_tgt}>\"\n")
            string(APPEND _toml "dest = \"$INSTDIR\\\\$<TARGET_FILE_NAME:${_tgt}>\"\n")
        endforeach()
        foreach(_fspec IN LISTS RSIS_FILES)
            string(FIND "${_fspec}" "=" _eq_pos REVERSE)
            if(_eq_pos GREATER -1)
                string(SUBSTRING "${_fspec}" 0 ${_eq_pos} _src_path)
                math(EXPR _dst_start "${_eq_pos} + 1")
                string(SUBSTRING "${_fspec}" ${_dst_start} -1 _dst_path)
            else()
                set(_src_path "${_fspec}")
                get_filename_component(_fname "${_src_path}" NAME)
                set(_dst_path "$INSTDIR\\${_fname}")
            endif()
            _rsis_toml_escape(_t_src "${_src_path}")
            _rsis_toml_escape_literal(_t_dst "${_dst_path}")
            string(APPEND _toml "\n[[files]]\n")
            string(APPEND _toml "source = \"${_t_src}\"\n")
            string(APPEND _toml "dest = \"${_t_dst}\"\n")
            _rsis_add_file_depend(_all_depends "${_src_path}" "${RSIS_BASE_DIR}")
        endforeach()

        file(GENERATE OUTPUT "${_gen_spec}" CONTENT "${_toml}")
        list(APPEND _all_depends "${_gen_spec}")

        set(_build_cmd
            "${RSIS_EXECUTABLE}" build "${_gen_spec}"
            "--out" "${RSIS_OUTPUT}"
            "--base-dir" "${RSIS_BASE_DIR}"
            ${_cmd_args}
        )
    endif()

    set(_target_all "")
    if(RSIS_ALL)
        set(_target_all "ALL")
    endif()

    add_custom_command(
        OUTPUT "${RSIS_OUTPUT}"
        COMMAND ${_build_cmd}
        DEPENDS ${_all_depends}
        COMMENT "Building RSIS installer ${target_name} ($<CONFIG>)"
        VERBATIM
    )

    add_custom_target(${target_name} ${_target_all}
        DEPENDS "${RSIS_OUTPUT}"
    )
endfunction()

# Pure-CMake full installer & scripting DSL (rsis-sdk/v1).
include("${CMAKE_CURRENT_LIST_DIR}/RsisDsl.cmake")
