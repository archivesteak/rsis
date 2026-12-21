//! Headless live Win32 GUI parity verification suite using our genuine Rust `stub` binaries:
//! 1. `.nsi` Classic wizard (`IDD_LICENSE=102`, `IDD_SELCOM=104`, `IDD_DIR=103`, `IDD_INST=105`,
//!    `IDD_INSTFILES=106`), Next/Back transitions, standard wizard controls (`1/2/3/1018/1028`),
//!    live `SM_CXPADDEDBORDER == 0` check inside `.onGUIInit` + PE subsystem `5.02`/`5.01` check,
//!    and zero `Nullsoft`/`NSIS Error` strings in every window & child control.
//! 2. Self-contained `.nsi` built-in native `nsDialogs` + `StartMenu` (`IDC_SM_TEXT=1001`,
//!    `IDC_SM_LOCATION=1002`, `IDC_SM_DIRLIST=1004`, `IDC_SM_CHECK=1005`) + `LangDLL` live GUI.
//! 3. `.ts` TypeScript frontend AND Pure Rust `Installer` builder live native GUI wizards
//!    (`IDD_WELCOME=112` -> `IDD_CUSTOM_HOST=114` -> `IDD_DIR=103` -> `IDD_INSTFILES=106` ->
//!    `IDD_FINISH=113`), verifying `IDC_WELCOME_TITLE=1036`, declarative controls `>= 2000`,
//!    `IDC_FINISH_TITLE=1038`, `IDC_FINISH_RUN=1039`, and Next/Back navigation.
//! 4. Optional host NSIS `Examples\example2.nsi` and `Modern UI\{Basic,WelcomeFinish}.nsi` live GUI
//!    parity (gracefully skipped when no host NSIS directory is configured or installed).
//!
//! Every spawned GUI process is wrapped in an RAII `ProcessGuard` and closed cleanly with zero
//! stray processes.

#![cfg(windows)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    assert_no_legacy_branding_file, compile_nsi_file_with_rsis, compile_nsi_str_with_rsis,
    compile_spec_with_rsis, compile_ts_str_with_rsis, from_wide_nul, optional_nsis_dir,
    optional_nsis_example, ProcessGuard,
};
use rsis::pe::{
    PeFile, IDCANCEL, IDC_BACK, IDC_CHILDRECT, IDC_COMBO1, IDC_DIR, IDC_EDIT1, IDC_INTROTEXT,
    IDC_SPACEAVAILABLE, IDC_SPACEREQUIRED, IDC_TREE1, IDC_VERSTR, IDOK,
};
use rsis::spec::{
    CustomControlKindSpec, ExecutionLevelSpec, Expr, FinishPageSpec, Installer, PageKindSpec,
    SpecCustomControl, SpecPage, Stmt, TargetArchSpec, UiColorSchemeSpec,
};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{IsWindowEnabled, VK_NEXT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetClientRect, GetDlgCtrlID, GetDlgItem,
    GetWindowRect, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
    SendMessageW, BM_CLICK, CBN_SELCHANGE, CB_SETCURSEL, WM_CLOSE, WM_COMMAND, WM_KEYDOWN,
    WM_SETTEXT,
};

const GUI_POLL_TIMEOUT: Duration = Duration::from_secs(6);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(4);

// Native RSIS page control IDs (`crates/rsis-stub/src/resource_ids.rs`)
const IDC_WELCOME_TITLE: i32 = 1036;
const IDC_FINISH_TITLE: i32 = 1038;
const IDC_FINISH_RUN: i32 = 1039;
const IDC_SM_TEXT: i32 = 1001;
const IDC_SM_LOCATION: i32 = 1002;
const IDC_SM_DIRLIST: i32 = 1004;
const IDC_SM_CHECK: i32 = 1005;
const NATIVE_CUSTOM_FIRST_ID: i32 = 2000;

#[derive(Debug, Clone)]
struct FoundDialog {
    hwnd: HWND,
    title: String,
    class_name: String,
    control_ids: BTreeSet<i32>,
    control_texts: Vec<(i32, String)>,
    window_rect: (i32, i32, i32, i32),
    client_rect: (i32, i32, i32, i32),
}

struct EnumTopState {
    target_pid: u32,
    found: Option<(HWND, String, String)>,
}

unsafe extern "system" fn enum_top_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam as *mut EnumTopState);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != state.target_pid {
        return 1;
    }
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }

    let mut class_buf = [0u16; 128];
    let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
    if class_len <= 0 {
        return 1;
    }
    let class_name = from_wide_nul(&class_buf[..class_len as usize]);
    if class_name != "#32770" {
        return 1;
    }

    let mut title_buf = [0u16; 512];
    let title_len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
    let title = if title_len > 0 {
        from_wide_nul(&title_buf[..title_len as usize])
    } else {
        String::new()
    };

    state.found = Some((hwnd, title, class_name));
    0
}

struct EnumChildState {
    ids: BTreeSet<i32>,
    texts: Vec<(i32, String)>,
}

unsafe extern "system" fn enum_child_controls_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let st = &mut *(lparam as *mut EnumChildState);
    let ctrl_id = GetDlgCtrlID(hwnd);
    if ctrl_id != 0 {
        st.ids.insert(ctrl_id);
    }
    let mut buf = [0u16; 512];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len > 0 {
        st.texts
            .push((ctrl_id, from_wide_nul(&buf[..len as usize])));
    }
    1
}

fn collect_child_controls(parent: HWND) -> (BTreeSet<i32>, Vec<(i32, String)>) {
    let mut st = EnumChildState {
        ids: BTreeSet::new(),
        texts: Vec::new(),
    };
    unsafe {
        let ptr = (&mut st as *mut EnumChildState) as LPARAM;
        EnumChildWindows(parent, Some(enum_child_controls_cb), ptr);
    }
    (st.ids, st.texts)
}

fn poll_dialog_predicate<F>(
    guard: &mut ProcessGuard,
    timeout: Duration,
    desc: &str,
    mut pred: F,
) -> FoundDialog
where
    F: FnMut(&FoundDialog) -> bool,
{
    let deadline = Instant::now() + timeout;
    let pid = guard.pid();
    let mut last_seen: Option<FoundDialog> = None;

    loop {
        if let Ok(Some(status)) = guard.try_wait() {
            panic!(
                "GUI installer (PID {pid}) exited prematurely with {:?} while waiting for {desc} (last_seen={last_seen:?})",
                status.code()
            );
        }

        let mut state = EnumTopState {
            target_pid: pid,
            found: None,
        };
        unsafe {
            let ptr = (&mut state as *mut EnumTopState) as LPARAM;
            EnumWindows(Some(enum_top_windows_cb), ptr);
        }

        if let Some((hwnd, title, class_name)) = state.found {
            let (control_ids, control_texts) = collect_child_controls(hwnd);
            let mut window_rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let mut client_rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            unsafe {
                GetWindowRect(hwnd, &mut window_rect);
                GetClientRect(hwnd, &mut client_rect);
            }
            let snapshot = FoundDialog {
                hwnd,
                title,
                class_name,
                control_ids,
                control_texts,
                window_rect: (
                    window_rect.left,
                    window_rect.top,
                    window_rect.right,
                    window_rect.bottom,
                ),
                client_rect: (
                    client_rect.left,
                    client_rect.top,
                    client_rect.right,
                    client_rect.bottom,
                ),
            };
            if pred(&snapshot) {
                return snapshot;
            }
            last_seen = Some(snapshot);
        }

        if Instant::now() >= deadline {
            panic!(
                "timed out after {timeout:?} waiting for {desc} on PID {pid} (last_seen={last_seen:?})"
            );
        }

        thread::sleep(Duration::from_millis(40));
    }
}

fn poll_for_installer_dialog(
    guard: &mut ProcessGuard,
    required_inner_ctrl_id: i32,
    timeout: Duration,
) -> FoundDialog {
    poll_dialog_predicate(
        guard,
        timeout,
        &format!("visible #32770 dialog with control {required_inner_ctrl_id}"),
        |snap| snap.control_ids.contains(&required_inner_ctrl_id) && !snap.title.is_empty(),
    )
}

fn assert_standard_wizard_controls_and_clean_branding(label: &str, dlg: &FoundDialog) {
    assert_eq!(
        dlg.class_name, "#32770",
        "[{label}] expected #32770 dialog class"
    );
    for (name, id) in [
        ("IDOK", IDOK as i32),
        ("IDCANCEL", IDCANCEL as i32),
        ("IDC_BACK", IDC_BACK as i32),
        ("IDC_CHILDRECT", IDC_CHILDRECT as i32),
        ("IDC_VERSTR", IDC_VERSTR as i32),
    ] {
        assert!(
            dlg.control_ids.contains(&id),
            "[{label}] missing standard wizard control {name} ({id}); enumerated control IDs: {:?}",
            dlg.control_ids
        );
    }

    // Verify zero legacy Nullsoft / NSIS Error strings in window title and every child control
    for forbidden in ["Nullsoft", "NSIS Error"] {
        assert!(
            !dlg.title.contains(forbidden),
            "[{label}] dialog title contains forbidden string '{forbidden}': '{}'",
            dlg.title
        );
        for (cid, text) in &dlg.control_texts {
            assert!(
                !text.contains(forbidden),
                "[{label}] control {cid} text contains forbidden string '{forbidden}': '{text}'"
            );
        }
    }

    // Verify valid Win32 dialog non-client frame geometry (window > client, compact classic frame)
    let win_w = dlg.window_rect.2 - dlg.window_rect.0;
    let cli_w = dlg.client_rect.2 - dlg.client_rect.0;
    let win_h = dlg.window_rect.3 - dlg.window_rect.1;
    let cli_h = dlg.client_rect.3 - dlg.client_rect.1;
    assert!(
        win_w > cli_w && win_h > cli_h,
        "[{label}] invalid window/client rects: win=({win_w}x{win_h}), client=({cli_w}x{cli_h})"
    );
}

fn spawn_gui_exe(exe_path: &Path) -> ProcessGuard {
    let mut cmd = Command::new(exe_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ProcessGuard::spawn(&mut cmd)
        .unwrap_or_else(|e| panic!("failed to spawn GUI '{}': {e}", exe_path.display()))
}

fn close_dialog_cleanly(label: &str, guard: &mut ProcessGuard, hwnd: HWND) {
    unsafe {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    let exit_status = guard
        .wait_timeout(CLOSE_TIMEOUT)
        .expect("wait after WM_CLOSE")
        .unwrap_or_else(|| {
            panic!("[{label}] GUI did not exit within {CLOSE_TIMEOUT:?} after WM_CLOSE")
        });
    let code = exit_status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 1,
        "[{label}] unexpected exit code {code} after WM_CLOSE"
    );
}

#[test]
fn gui_classic_nsi_wizard_nav_and_zero_padded_border_metric() {
    let work = TempDir::new().expect("create work tempdir");
    let exe_path = work.path().join("wizard_nav_gui.exe");
    let metric_file = work.path().join("gui_metrics.txt");
    fs::write(
        work.path().join("license.txt"),
        b"RSIS Interactive Wizard License Text\r\n",
    )
    .expect("write license.txt");

    let script = format!(
        r#"
Name "RSIS Wizard Nav"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
InstallDir "$TEMP\RsisWizardNav"
LicenseData "license.txt"

Page license
Page components
Page directory
Page instfiles

Function .onGUIInit
  ; Query SM_CXPADDEDBORDER (92) directly inside the live Win32 GUI process!
  System::Call "user32::GetSystemMetrics(i 92) i .r0"
  FileOpen $9 "{}" w
  FileWrite $9 "SM_CXPADDEDBORDER=$0"
  FileClose $9
FunctionEnd

Section "Core"
  Nop
SectionEnd

Section "Optional"
  Nop
SectionEnd
"#,
        metric_file.display()
    );

    compile_nsi_str_with_rsis(&script, "wizard_nav_gui.nsi", work.path(), &exe_path);
    assert_no_legacy_branding_file(&exe_path);

    // Verify PE subsystem version is 5.02 (x64 classic Win32 frame metric compatibility)
    let pe_bytes = fs::read(&exe_path).unwrap();
    let pe = PeFile::parse(&pe_bytes).unwrap();
    assert_eq!(
        (
            pe.headers().optional_header.major_subsystem_version,
            pe.headers().optional_header.minor_subsystem_version
        ),
        (5, 2),
        "x64 GUI stub must declare PE subsystem 5.02 for SM_CXPADDEDBORDER == 0"
    );

    let mut guard = spawn_gui_exe(&exe_path);

    // 1. Starts on License page (IDD_LICENSE -> IDC_EDIT1)
    let lic_dlg = poll_for_installer_dialog(&mut guard, IDC_EDIT1 as i32, GUI_POLL_TIMEOUT);
    assert!(lic_dlg.title.contains("RSIS Wizard Nav"));
    assert_standard_wizard_controls_and_clean_branding("classic-license", &lic_dlg);

    // Verify .onGUIInit observed exact Win32 SM_CXPADDEDBORDER == 0!
    let metric_text = fs::read_to_string(&metric_file).expect("read gui_metrics.txt");
    assert_eq!(
        metric_text.trim(),
        "SM_CXPADDEDBORDER=0",
        "live GUI process must observe SM_CXPADDEDBORDER == 0"
    );

    // 2. Click Next (IDOK) -> Components page (IDD_SELCOM -> IDC_TREE1)
    unsafe {
        PostMessageW(lic_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let comp_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "Components page (IDC_TREE1 present, IDC_EDIT1 gone)",
        |snap| {
            snap.control_ids.contains(&(IDC_TREE1 as i32))
                && !snap.control_ids.contains(&(IDC_EDIT1 as i32))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("classic-components", &comp_dlg);

    // 3. Click Next (IDOK) -> Directory page (IDD_DIR -> IDC_DIR)
    unsafe {
        PostMessageW(comp_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let dir_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "Directory page (IDC_DIR present, IDC_TREE1 gone)",
        |snap| {
            snap.control_ids.contains(&(IDC_DIR as i32))
                && !snap.control_ids.contains(&(IDC_TREE1 as i32))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("classic-directory", &dir_dlg);

    // 4. Click Back (IDC_BACK) -> Components page
    unsafe {
        PostMessageW(dir_dlg.hwnd, WM_COMMAND, IDC_BACK as WPARAM, 0);
    }
    let back_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "Back to Components page (IDC_TREE1 present, IDC_DIR gone)",
        |snap| {
            snap.control_ids.contains(&(IDC_TREE1 as i32))
                && !snap.control_ids.contains(&(IDC_DIR as i32))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("classic-back-components", &back_dlg);

    close_dialog_cleanly("classic-nsi", &mut guard, back_dlg.hwnd);
}

#[test]
fn gui_self_contained_nsdialogs_and_startmenu_builtin_plugins_live() {
    let work = TempDir::new().expect("create work tempdir");
    let exe_path = work.path().join("builtin_gui_plugins.exe");
    let result_file = work.path().join("plugin_results.txt");
    let result_path_nsi = result_file.display().to_string();

    let script = format!(
        r#"
Name "RSIS Builtin GUI Plugins"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
InstallDir "$TEMP\RsisBuiltinGui"

Var Dialog
Var Label
Var UnlockBtn
Var NsdUnlocked
Var NsdClicked
Var NsdTimerTicks
Var SmInitHandle
Var SmFolder
Var SmLeaveRan
Var PickedLang

Page custom NsDialogsPageCreate NsDialogsPageLeave
Page custom StartMenuPageCreate StartMenuPageLeave
Page directory
Page instfiles

Function .onInit
  LangDLL::LangDialog "Choose RSIS Language" "Select language:" A "English" "1033" "Deutsch" "1031" ""
  Pop $PickedLang
  StrCpy $NsdUnlocked "0"
  StrCpy $NsdClicked "0"
  StrCpy $NsdTimerTicks "0"
  StrCpy $SmLeaveRan "0"
FunctionEnd

Function OnNsdButtonClick
  Pop $0
  StrCpy $NsdClicked "1"
  StrCpy $NsdUnlocked "1"
FunctionEnd

Function OnNsdTimer
  StrCpy $NsdTimerTicks "1"
FunctionEnd

Function NsDialogsPageCreate
  nsDialogs::Create 1018
  Pop $Dialog
  nsDialogs::SetRTL 0
  nsDialogs::CreateControl STATIC 0x50000000 0 0 12u 100% 14u "Native Built-In nsDialogs Label"
  Pop $Label
  nsDialogs::CreateControl BUTTON 0x50010000 0 0 32u 120u 16u "Unlock Next"
  Pop $UnlockBtn
  GetFunctionAddress $0 OnNsdButtonClick
  nsDialogs::OnClick $UnlockBtn $0
  GetFunctionAddress $0 OnNsdTimer
  nsDialogs::CreateTimer $0 50
  nsDialogs::Show
FunctionEnd

Function NsDialogsPageLeave
  StrCmp $NsdUnlocked "1" +2
  Abort
FunctionEnd

Function StartMenuPageCreate
  StartMenu::Init /noicon /checknoshortcuts "Do not create shortcuts" "RSIS Builtin App"
  Pop $SmInitHandle
  StartMenu::Show
  ; Matches upstream StartMenu.c: top of stack is "success", next item is selected folder.
  Pop $R0
  Pop $SmFolder
  FileOpen $9 "{result_path_nsi}" w
  FileWrite $9 "LANG=$PickedLang|CLICKED=$NsdClicked|TIMER=$NsdTimerTicks|SM_INIT=$SmInitHandle|SM_LEAVE=$SmLeaveRan|SM_STATUS=$R0|SM_FOLDER=$SmFolder"
  FileClose $9
FunctionEnd

Function StartMenuPageLeave
  StrCpy $SmLeaveRan "1"
FunctionEnd

Section "Main"
  Nop
SectionEnd
"#
    );

    compile_nsi_str_with_rsis(&script, "builtin_gui.nsi", work.path(), &exe_path);
    assert_no_legacy_branding_file(&exe_path);

    let mut guard = spawn_gui_exe(&exe_path);

    // 0. Live LangDLL modal dialog before main wizard (ComboBox + OK + Cancel)
    let lang_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "live LangDLL modal dialog",
        |snap| {
            snap.title.contains("Choose RSIS Language")
                && snap.control_ids.contains(&(IDOK as i32))
                && snap.control_ids.contains(&(IDCANCEL as i32))
                && snap.control_ids.contains(&1001)
        },
    );
    unsafe {
        PostMessageW(lang_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }

    // 1. First page: built-in native nsDialogs page (dynamic control ID >= 1200 + label text + button)
    let nsd_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "built-in nsDialogs custom page",
        |snap| {
            snap.title.contains("RSIS Builtin GUI Plugins")
                && snap.control_ids.iter().any(|&id| id >= 1200)
                && snap
                    .control_texts
                    .iter()
                    .any(|(_, t)| t.contains("Native Built-In nsDialogs Label"))
                && snap
                    .control_texts
                    .iter()
                    .any(|(_, t)| t.contains("Unlock Next"))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("builtin-nsDialogs", &nsd_dlg);

    // Clicking Next before clicking "Unlock Next" must be aborted by NsDialogsPageLeave!
    unsafe {
        PostMessageW(nsd_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    thread::sleep(Duration::from_millis(180));
    let still_nsd = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "nsDialogs remains open after leave_func Abort",
        |snap| snap.control_ids.iter().any(|&id| id >= 1200),
    );
    assert!(!still_nsd.control_ids.contains(&IDC_SM_DIRLIST));

    // Find the "Unlock Next" button HWND inside nsDialogs child window and click it.
    struct FindBtnState<'a> {
        target: &'a str,
        found: HWND,
    }
    unsafe extern "system" fn find_btn_cb(hwnd: HWND, lp: LPARAM) -> BOOL {
        let st = &mut *(lp as *mut FindBtnState<'_>);
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 && from_wide_nul(&buf[..len as usize]).contains(st.target) {
            st.found = hwnd;
            return 0;
        }
        1
    }
    unsafe {
        let mut st = FindBtnState {
            target: "Unlock Next",
            found: std::ptr::null_mut(),
        };
        EnumChildWindows(nsd_dlg.hwnd, Some(find_btn_cb), (&mut st as *mut _) as LPARAM);
        let unlock_btn_hwnd = st.found;
        assert!(!unlock_btn_hwnd.is_null(), "Unlock Next button HWND not found");
        SendMessageW(unlock_btn_hwnd, BM_CLICK, 0, 0);
    }
    // Give the 50ms timer at least one tick to fire before advancing.
    thread::sleep(Duration::from_millis(150));

    // 2. Click Next -> built-in native StartMenu page (1001, 1002, 1004, 1005)
    unsafe {
        PostMessageW(nsd_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let sm_dlg = poll_dialog_predicate(
        &mut guard,
        GUI_POLL_TIMEOUT,
        "built-in StartMenu page (1001, 1002, 1004, 1005)",
        |snap| {
            snap.control_ids.contains(&IDC_SM_TEXT)
                && snap.control_ids.contains(&IDC_SM_LOCATION)
                && snap.control_ids.contains(&IDC_SM_DIRLIST)
                && snap.control_ids.contains(&IDC_SM_CHECK)
        },
    );
    assert_standard_wizard_controls_and_clean_branding("builtin-StartMenu", &sm_dlg);

    // Exercise StartMenu folder validation toggling IDOK on invalid/empty/checkbox/valid!
    let (h_sm_loc, h_sm_chk, h_sm_ok) = unsafe {
        struct FindIds {
            loc: HWND,
            chk: HWND,
        }
        unsafe extern "system" fn find_sm_cb(hwnd: HWND, lp: LPARAM) -> BOOL {
            let st = &mut *(lp as *mut FindIds);
            match GetDlgCtrlID(hwnd) {
                IDC_SM_LOCATION => st.loc = hwnd,
                IDC_SM_CHECK => st.chk = hwnd,
                _ => {}
            }
            1
        }
        let mut st = FindIds {
            loc: std::ptr::null_mut(),
            chk: std::ptr::null_mut(),
        };
        EnumChildWindows(sm_dlg.hwnd, Some(find_sm_cb), (&mut st as *mut _) as LPARAM);
        (st.loc, st.chk, GetDlgItem(sm_dlg.hwnd, IDOK as i32))
    };
    assert!(!h_sm_loc.is_null() && !h_sm_chk.is_null() && !h_sm_ok.is_null());
    let wide_nul = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    unsafe {
        let bad = wide_nul("bad*folder");
        // Use WM_SETTEXT rather than SetWindowTextW so Win32 marshals the string cross-process
        // and EDIT emits EN_CHANGE synchronously to sm_dialog_proc.
        SendMessageW(h_sm_loc, WM_SETTEXT, 0, bad.as_ptr() as isize);
        assert_eq!(IsWindowEnabled(h_sm_ok), 0, "invalid StartMenu name must disable IDOK");

        // Checking "Do not create shortcuts" re-enables IDOK even if folder text is invalid.
        SendMessageW(h_sm_chk, BM_CLICK, 0, 0);
        assert_ne!(IsWindowEnabled(h_sm_ok), 0, "IDC_SM_CHECK checked must enable IDOK");

        // Unchecking disables IDOK again while folder text is still invalid.
        SendMessageW(h_sm_chk, BM_CLICK, 0, 0);
        assert_eq!(IsWindowEnabled(h_sm_ok), 0, "IDC_SM_CHECK unchecked must re-validate");

        let valid = wide_nul("RSIS Valid App");
        SendMessageW(h_sm_loc, WM_SETTEXT, 0, valid.as_ptr() as isize);
        assert_ne!(IsWindowEnabled(h_sm_ok), 0, "valid StartMenu name must enable IDOK");
    }

    // 3. Click Next -> StartMenuPageLeave writes result file -> Directory page (IDC_DIR)
    unsafe {
        PostMessageW(sm_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let dir_dlg = poll_for_installer_dialog(&mut guard, IDC_DIR as i32, GUI_POLL_TIMEOUT);
    assert_standard_wizard_controls_and_clean_branding("builtin-Dir", &dir_dlg);

    let result_text = fs::read_to_string(&result_file).expect("read plugin_results.txt");
    assert!(result_text.contains("LANG=1033") || result_text.contains("LANG=1031"), "got {result_text}");
    assert!(result_text.contains("CLICKED=1"), "nsDialogs OnClick must run: {result_text}");
    assert!(result_text.contains("TIMER=1"), "nsDialogs timer must fire: {result_text}");
    assert!(result_text.contains("SM_LEAVE=1"), "StartMenu leave_func must run: {result_text}");
    assert!(result_text.contains("SM_STATUS=success"), "StartMenu status must be success: {result_text}");
    assert!(result_text.contains("SM_FOLDER=RSIS Valid App"), "got {result_text}");
    let sm_init = result_text
        .split('|')
        .find_map(|p| p.strip_prefix("SM_INIT="))
        .unwrap_or("");
    assert!(
        !sm_init.is_empty() && !sm_init.starts_with("error"),
        "StartMenu::Init must push valid HWND or success, got {sm_init:?}"
    );

    close_dialog_cleanly("builtin-gui-plugins", &mut guard, dir_dlg.hwnd);
}

#[test]
fn gui_components_dir_richedit_and_dark_d2d_live() {
    let work = TempDir::new().expect("create work tempdir");
    let rtf_path = work.path().join("license.rtf");
    let mut rtf = String::from(r"{\rtf1\ansi{\fonttbl\f0 Segoe UI;}\f0\fs18 ");
    for i in 0..40 {
        rtf.push_str(&format!(r"License paragraph {i} with https://example.com/doc \par "));
    }
    rtf.push('}');
    fs::write(&rtf_path, rtf.as_bytes()).expect("write license.rtf");

    // 1. Classic/MUI2 .nsi: RTF scrolling (EN_MSGFILTER), Components InstType/SF_RO/SpaceRequired,
    //    and Directory validation + SpaceAvailable.
    let classic_exe = work.path().join("classic_widgets_gui.exe");
    let classic_nsi = r#"
Name "RSIS Classic Widgets"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
InstallDir "$TEMP\RsisClassicWidgets"
LicenseData "license.rtf"
InstType "Full"
InstType "Minimal"

Page license
Page components
Page directory
Page instfiles

SectionGroup "Group"
  Section "Core" SecCore
    SectionIn 1 2 RO
    Nop
  SectionEnd
  Section "Extras" SecExtras
    SectionIn 1
    Nop
  SectionEnd
SectionGroupEnd
"#;
    compile_nsi_str_with_rsis(classic_nsi, "classic_widgets.nsi", work.path(), &classic_exe);
    let mut c_guard = spawn_gui_exe(&classic_exe);

    let lic_dlg = poll_for_installer_dialog(&mut c_guard, IDC_EDIT1 as i32, GUI_POLL_TIMEOUT);
    // Send VK_NEXT to RichEdit20W — must not crash, advance dialog, or swallow scroll.
    unsafe {
        let mut h_lic: HWND = std::ptr::null_mut();
        unsafe extern "system" fn find_lic(hwnd: HWND, lp: LPARAM) -> BOOL {
            if GetDlgCtrlID(hwnd) == IDC_EDIT1 as i32 {
                *(lp as *mut HWND) = hwnd;
                return 0;
            }
            1
        }
        EnumChildWindows(lic_dlg.hwnd, Some(find_lic), (&mut h_lic as *mut _) as LPARAM);
        assert!(!h_lic.is_null());
        SendMessageW(h_lic, WM_KEYDOWN, VK_NEXT as WPARAM, 0);
    }
    unsafe {
        PostMessageW(lic_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }

    let comp_dlg = poll_for_installer_dialog(&mut c_guard, IDC_TREE1 as i32, GUI_POLL_TIMEOUT);
    assert!(comp_dlg.control_ids.contains(&(IDC_COMBO1 as i32)));
    assert!(comp_dlg.control_ids.contains(&(IDC_SPACEREQUIRED as i32)));
    unsafe {
        let mut h_combo: HWND = std::ptr::null_mut();
        unsafe extern "system" fn find_combo(hwnd: HWND, lp: LPARAM) -> BOOL {
            if GetDlgCtrlID(hwnd) == IDC_COMBO1 as i32 {
                *(lp as *mut HWND) = hwnd;
                return 0;
            }
            1
        }
        EnumChildWindows(comp_dlg.hwnd, Some(find_combo), (&mut h_combo as *mut _) as LPARAM);
        if !h_combo.is_null() {
            SendMessageW(h_combo, CB_SETCURSEL, 1, 0);
            SendMessageW(
                comp_dlg.hwnd,
                WM_COMMAND,
                ((CBN_SELCHANGE as usize) << 16) | (IDC_COMBO1 as usize),
                h_combo as isize,
            );
        }
        PostMessageW(comp_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }

    let dir_dlg = poll_dialog_predicate(
        &mut c_guard,
        GUI_POLL_TIMEOUT,
        "IDD_DIR with IDC_DIR and IDC_SPACEAVAILABLE",
        |snap| {
            snap.control_ids.contains(&(IDC_DIR as i32))
                && snap.control_ids.contains(&(IDC_SPACEAVAILABLE as i32))
                && !snap.title.is_empty()
        },
    );
    unsafe {
        let mut h_dir: HWND = std::ptr::null_mut();
        unsafe extern "system" fn find_dir(hwnd: HWND, lp: LPARAM) -> BOOL {
            if GetDlgCtrlID(hwnd) == IDC_DIR as i32 {
                *(lp as *mut HWND) = hwnd;
                return 0;
            }
            1
        }
        EnumChildWindows(dir_dlg.hwnd, Some(find_dir), (&mut h_dir as *mut _) as LPARAM);
        let h_ok = GetDlgItem(dir_dlg.hwnd, IDOK as i32);
        let invalid: Vec<u16> = "not-a-valid-path".encode_utf16().chain(Some(0)).collect();
        SendMessageW(h_dir, WM_SETTEXT, 0, invalid.as_ptr() as isize);
        assert_eq!(IsWindowEnabled(h_ok), 0, "invalid dir path must disable IDOK");
        let valid: Vec<u16> = work
            .path()
            .join("ok_dir")
            .display()
            .to_string()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        SendMessageW(h_dir, WM_SETTEXT, 0, valid.as_ptr() as isize);
        assert_ne!(IsWindowEnabled(h_ok), 0, "valid dir path must enable IDOK");
    }
    close_dialog_cleanly("classic-widgets", &mut c_guard, dir_dlg.hwnd);

    // 2. Modern dark mode + D2D widgets (Card, AccentButton, ModernProgress, RichText) +
    //    live UiSetTheme toggle + UiRunAsync callback.
    let async_marker = work.path().join("async_done.txt");
    let modern_exe = work.path().join("modern_dark_d2d.exe");
    let mut custom_page = SpecPage::new(PageKindSpec::NativeCustom);
    custom_page.controls.push(SpecCustomControl {
        id: "card".into(),
        kind: CustomControlKindSpec::Card,
        x: 8,
        y: 8,
        width: 260,
        height: 110,
        ..SpecCustomControl::default()
    });
    custom_page.controls.push(SpecCustomControl {
        id: "toggle".into(),
        kind: CustomControlKindSpec::AccentButton,
        text: "Toggle Theme".into(),
        x: 16,
        y: 16,
        width: 110,
        height: 24,
        on_click: Some("toggleTheme".into()),
        ..SpecCustomControl::default()
    });
    custom_page.controls.push(SpecCustomControl {
        id: "prog".into(),
        kind: CustomControlKindSpec::ModernProgress,
        x: 16,
        y: 48,
        width: 240,
        height: 10,
        value: 50,
        min: 0,
        max: 100,
        ..SpecCustomControl::default()
    });
    custom_page.controls.push(SpecCustomControl {
        id: "rt".into(),
        kind: CustomControlKindSpec::RichText,
        text: "Dark RichText".into(),
        x: 16,
        y: 66,
        width: 240,
        height: 40,
        ..SpecCustomControl::default()
    });

    let modern_spec = Installer::new("RSIS Dark D2D Live")
        .arch(TargetArchSpec::X64)
        .out_file(&modern_exe)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(false)
        .ui_config(|u| u.mui2().color_scheme(UiColorSchemeSpec::Dark))
        .page(custom_page)
        .page(SpecPage::new(PageKindSpec::InstFiles))
        .function(
            "toggleTheme",
            std::iter::empty::<&str>(),
            vec![
                Stmt::UiSetTheme {
                    color_scheme: Expr::Str {
                        value: "light".into(),
                    },
                    backdrop: Expr::Str {
                        value: "none".into(),
                    },
                    corner: Expr::Str {
                        value: "default".into(),
                    },
                    accent_color: Expr::Int { value: -2 },
                },
                Stmt::UiSetTheme {
                    color_scheme: Expr::Str {
                        value: "dark".into(),
                    },
                    backdrop: Expr::Str {
                        value: "none".into(),
                    },
                    corner: Expr::Str {
                        value: "round".into(),
                    },
                    accent_color: Expr::Int { value: -2 },
                },
                Stmt::UiRunAsync {
                    task_func: "bgTask".into(),
                    on_done_func: Some("bgDone".into()),
                },
            ],
        )
        .function("bgTask", std::iter::empty::<&str>(), vec![])
        .function(
            "bgDone",
            std::iter::empty::<&str>(),
            vec![Stmt::WriteTextFile {
                path: Expr::Str {
                    value: async_marker.display().to_string(),
                },
                content: Expr::Str {
                    value: "ASYNC_OK".into(),
                },
            }],
        )
        .build()
        .unwrap();

    compile_spec_with_rsis(&modern_spec, &modern_exe);
    let mut m_guard = spawn_gui_exe(&modern_exe);
    let m_dlg = poll_for_installer_dialog(&mut m_guard, NATIVE_CUSTOM_FIRST_ID, GUI_POLL_TIMEOUT);
    assert_standard_wizard_controls_and_clean_branding("modern-dark-d2d", &m_dlg);

    // Confirm RsisD2DCanvas widgets exist and click the AccentButton to trigger theme switch + runAsync.
    let (d2d_count, h_toggle) = unsafe {
        struct D2dScan {
            count: usize,
            toggle: HWND,
        }
        unsafe extern "system" fn scan_cb(hwnd: HWND, lp: LPARAM) -> BOOL {
            let st = &mut *(lp as *mut D2dScan);
            let mut cls = [0u16; 64];
            let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
            if n > 0 && from_wide_nul(&cls[..n as usize]).eq_ignore_ascii_case("RsisD2DCanvas") {
                st.count += 1;
            }
            if GetDlgCtrlID(hwnd) == NATIVE_CUSTOM_FIRST_ID + 2 {
                st.toggle = hwnd;
            }
            1
        }
        let mut st = D2dScan {
            count: 0,
            toggle: std::ptr::null_mut(),
        };
        EnumChildWindows(m_dlg.hwnd, Some(scan_cb), (&mut st as *mut _) as LPARAM);
        (st.count, st.toggle)
    };
    assert!(d2d_count >= 3, "expected >=3 RsisD2DCanvas controls, got {d2d_count}");
    assert!(!h_toggle.is_null(), "AccentButton HWND missing");
    unsafe {
        PostMessageW(
            m_dlg.hwnd,
            WM_COMMAND,
            (NATIVE_CUSTOM_FIRST_ID + 2) as WPARAM,
            h_toggle as isize,
        );
    }
    let deadline = Instant::now() + GUI_POLL_TIMEOUT;
    while !async_marker.is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(40));
    }
    assert_eq!(
        fs::read_to_string(&async_marker).unwrap_or_default(),
        "ASYNC_OK",
        "UiRunAsync onDone callback must execute cleanly on the GUI thread"
    );
    close_dialog_cleanly("modern-dark-d2d", &mut m_guard, m_dlg.hwnd);
}

#[test]
fn gui_ts_and_pure_rust_native_welcome_custom_and_finish_pages_live() {
    let work = TempDir::new().expect("create work tempdir");
    let ts_install_dir = work.path().join("ts_gui_install");
    let ts_exe = work.path().join("ts_native_gui.exe");
    fs::write(work.path().join("payload.txt"), b"TS GUI Payload").unwrap();

    // 1. TypeScript frontend with native Welcome (112) -> Custom (114) -> InstFiles (106) -> Finish (113)
    let ts_install_dir_escaped = ts_install_dir.display().to_string().replace('\\', "\\\\");
    let ts_src = format!(
        r#"
export default defineInstaller({{
  name: "RSIS TS Native GUI",
  version: "1.0.0",
  arch: "x64",
  installDir: "{ts_install_dir_escaped}",
  autoUninstall: false,
  pe: {{ requestExecutionLevel: "user" }},
  ui: {{
    welcome: {{
      title: "Welcome to RSIS TS Setup",
      text: "This wizard tests native IDD_WELCOME, IDD_CUSTOM_HOST, and IDD_FINISH.",
    }},
    finish: {{
      title: "TS Setup Complete",
      text: "Finished installing RSIS TS Native GUI.",
      runText: "Launch application (unchecked test)",
    }},
    pages: [
      {{ kind: "welcome" }},
      {{
        kind: "nativeCustom",
        caption: "Custom Options",
        controls: [
          {{ id: "lbl", kind: "label", text: "Choose options:", x: 10, y: 10, width: 200, height: 14 }},
          {{ id: "chk", kind: "checkbox", text: "Enable telemetry opt-in", x: 10, y: 30, width: 200, height: 14 }},
        ],
      }},
      {{ kind: "instFiles" }},
      {{ kind: "finish" }},
    ],
  }},
  files: [
    {{ source: "payload.txt", dest: "payload.txt" }},
  ],
}});
"#
    );

    compile_ts_str_with_rsis(&ts_src, "gui.ts", work.path(), &ts_exe);
    assert_no_legacy_branding_file(&ts_exe);

    let mut ts_guard = spawn_gui_exe(&ts_exe);

    // Page 0: IDD_WELCOME (112) with IDC_WELCOME_TITLE (1036)
    let welcome_dlg = poll_dialog_predicate(
        &mut ts_guard,
        GUI_POLL_TIMEOUT,
        "TS native IDD_WELCOME (IDC_WELCOME_TITLE=1036)",
        |snap| {
            snap.control_ids.contains(&IDC_WELCOME_TITLE)
                && snap
                    .control_texts
                    .iter()
                    .any(|(id, t)| *id == IDC_WELCOME_TITLE && t.contains("Welcome to RSIS TS Setup"))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("ts-welcome", &welcome_dlg);

    // Advance -> Page 1: IDD_CUSTOM_HOST (114) with declarative controls at 2000 & 2002
    unsafe {
        PostMessageW(welcome_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let custom_dlg = poll_dialog_predicate(
        &mut ts_guard,
        GUI_POLL_TIMEOUT,
        "TS native IDD_CUSTOM_HOST (controls 2000 & 2002)",
        |snap| {
            !snap
                .control_texts
                .iter()
                .any(|(id, t)| *id == IDC_WELCOME_TITLE && t.contains("Welcome to RSIS TS Setup"))
                && snap.control_ids.contains(&NATIVE_CUSTOM_FIRST_ID)
                && snap.control_ids.contains(&(NATIVE_CUSTOM_FIRST_ID + 2))
                && snap
                    .control_texts
                    .iter()
                    .any(|(_, t)| t.contains("Enable telemetry opt-in"))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("ts-custom-host", &custom_dlg);

    // Advance -> Page 2 (InstFiles runs automatically & installs payload.txt) -> Page 3: IDD_FINISH (113)
    unsafe {
        PostMessageW(custom_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    // Wait for InstFiles to complete and auto-advance to IDD_FINISH (MUI2 default auto-closes InstFiles).
    let finish_dlg = poll_dialog_predicate(
        &mut ts_guard,
        GUI_POLL_TIMEOUT,
        "TS native IDD_FINISH (IDC_FINISH_TITLE=1038)",
        |snap| {
            snap.control_texts
                .iter()
                .any(|(id, t)| *id == IDC_FINISH_TITLE && t.contains("TS Setup Complete"))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("ts-finish", &finish_dlg);
    assert!(
        finish_dlg.control_ids.contains(&IDC_FINISH_RUN),
        "IDD_FINISH missing IDC_FINISH_RUN (1039): {:?}",
        finish_dlg.control_ids
    );
    assert!(ts_install_dir.join("payload.txt").is_file());
    // Click Finish (`IDOK`) on `IDD_FINISH` and confirm clean exit code 0!
    unsafe {
        PostMessageW(finish_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let ts_exit = ts_guard
        .wait_timeout(CLOSE_TIMEOUT)
        .expect("wait after Finish click")
        .expect("ts-native-gui did not exit cleanly after clicking Finish (IDOK)");
    assert_eq!(ts_exit.code(), Some(0), "Finish button must exit with code 0");

    // 2. Pure Rust `Installer` fluent builder native GUI (Welcome 112 -> Custom 114 -> Directory 103)
    let rust_exe = work.path().join("rust_native_gui.exe");
    let mut custom_page = SpecPage::new(PageKindSpec::NativeCustom);
    custom_page.controls.push(SpecCustomControl {
        id: "info".into(),
        kind: CustomControlKindSpec::Label,
        text: "Pure Rust Declarative Control".into(),
        x: 10,
        y: 12,
        width: 220,
        height: 14,
        ..SpecCustomControl::default()
    });

    let rust_spec = Installer::new("RSIS Rust Native GUI")
        .arch(TargetArchSpec::X86)
        .out_file(&rust_exe)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(false)
        .welcome("Pure Rust Welcome", "Welcome from fluent Rust builder")
        .finish(FinishPageSpec {
            title: Some("Pure Rust Done".into()),
            text: Some("All done.".into()),
            ..FinishPageSpec::default()
        })
        .page(SpecPage::new(PageKindSpec::Welcome))
        .page(custom_page)
        .page(SpecPage::new(PageKindSpec::Directory))
        .page(SpecPage::new(PageKindSpec::InstFiles))
        .page(SpecPage::new(PageKindSpec::Finish))
        .file_bytes(b"rust gui payload".to_vec(), "rust.txt")
        .build()
        .unwrap();

    compile_spec_with_rsis(&rust_spec, &rust_exe);
    assert_no_legacy_branding_file(&rust_exe);

    // Verify x86 PE subsystem version is 5.01
    let pe_x86 = PeFile::parse(&fs::read(&rust_exe).unwrap()).unwrap();
    assert_eq!(
        (
            pe_x86.headers().optional_header.major_subsystem_version,
            pe_x86.headers().optional_header.minor_subsystem_version
        ),
        (5, 1),
        "x86 GUI stub must declare PE subsystem 5.01 for SM_CXPADDEDBORDER == 0"
    );

    let mut rust_guard = spawn_gui_exe(&rust_exe);
    let r_wel = poll_dialog_predicate(
        &mut rust_guard,
        GUI_POLL_TIMEOUT,
        "Rust native IDD_WELCOME",
        |snap| {
            snap.control_texts
                .iter()
                .any(|(id, t)| *id == IDC_WELCOME_TITLE && t.contains("Pure Rust Welcome"))
        },
    );
    assert_standard_wizard_controls_and_clean_branding("rust-welcome", &r_wel);

    unsafe {
        PostMessageW(r_wel.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let r_cust = poll_for_installer_dialog(&mut rust_guard, NATIVE_CUSTOM_FIRST_ID, GUI_POLL_TIMEOUT);
    assert_standard_wizard_controls_and_clean_branding("rust-custom", &r_cust);
    assert!(r_cust
        .control_texts
        .iter()
        .any(|(_, t)| t.contains("Pure Rust Declarative Control")));

    unsafe {
        PostMessageW(r_cust.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
    }
    let r_dir = poll_for_installer_dialog(&mut rust_guard, IDC_DIR as i32, GUI_POLL_TIMEOUT);
    assert_standard_wizard_controls_and_clean_branding("rust-directory", &r_dir);

    close_dialog_cleanly("rust-native-gui", &mut rust_guard, r_dir.hwnd);
}

#[test]
fn gui_optional_host_nsis_example2_and_mui2_parity() {
    let Some(nsis_root) = optional_nsis_dir() else {
        return;
    };

    let work = TempDir::new().expect("create work tempdir");

    // 1. example2.nsi (patched admin -> user so UAC never blocks)
    if let Some(ex2_path) = optional_nsis_example("example2.nsi") {
        let orig_src = fs::read_to_string(&ex2_path).expect("read example2.nsi");
        let patched_src = orig_src.replace(
            "RequestExecutionLevel admin",
            "RequestExecutionLevel user",
        );
        let exe_path = work.path().join("example2_gui.exe");
        compile_nsi_str_with_rsis(
            &patched_src,
            "example2.nsi",
            &nsis_root.join("Examples"),
            &exe_path,
        );
        let mut guard = spawn_gui_exe(&exe_path);
        let dlg = poll_for_installer_dialog(&mut guard, IDC_TREE1 as i32, GUI_POLL_TIMEOUT);
        assert!(dlg.title.contains("Example2"));
        assert_standard_wizard_controls_and_clean_branding("example2", &dlg);
        assert!(dlg.control_ids.contains(&(IDC_INTROTEXT as i32)));
        close_dialog_cleanly("example2", &mut guard, dlg.hwnd);
    }

    // 2. Modern UI\Basic.nsi
    if let Some(mui_basic) = optional_nsis_example(r"Modern UI\Basic.nsi") {
        let exe_path = work.path().join("mui_basic_gui.exe");
        compile_nsi_file_with_rsis(&mui_basic, &exe_path);
        let mut guard = spawn_gui_exe(&exe_path);
        let dlg = poll_for_installer_dialog(&mut guard, IDC_EDIT1 as i32, GUI_POLL_TIMEOUT);
        assert!(dlg.title.contains("Modern UI Test"));
        assert_standard_wizard_controls_and_clean_branding("MUI2 Basic", &dlg);
        let _ = guard.kill_and_wait().expect("reap MUI2 Basic");
    }

    // 3. Modern UI\WelcomeFinish.nsi (built-in native nsDialogs!)
    if let Some(mui_wf) = optional_nsis_example(r"Modern UI\WelcomeFinish.nsi") {
        let exe_path = work.path().join("mui_wf_gui.exe");
        compile_nsi_file_with_rsis(&mui_wf, &exe_path);
        let mut guard = spawn_gui_exe(&exe_path);

        let welcome_dlg = poll_dialog_predicate(
            &mut guard,
            GUI_POLL_TIMEOUT,
            "MUI2 Welcome page via native nsDialogs",
            |snap| {
                snap.title.contains("Modern UI Test")
                    && snap.control_ids.iter().any(|&id| id >= 1200)
            },
        );
        assert_standard_wizard_controls_and_clean_branding("MUI2 Welcome", &welcome_dlg);

        unsafe {
            PostMessageW(welcome_dlg.hwnd, WM_COMMAND, IDOK as WPARAM, 0);
        }
        let lic_dlg = poll_for_installer_dialog(&mut guard, IDC_EDIT1 as i32, GUI_POLL_TIMEOUT);
        assert_standard_wizard_controls_and_clean_branding("MUI2 License", &lic_dlg);

        unsafe {
            PostMessageW(lic_dlg.hwnd, WM_COMMAND, IDC_BACK as WPARAM, 0);
        }
        let back_welcome = poll_dialog_predicate(
            &mut guard,
            GUI_POLL_TIMEOUT,
            "MUI2 Back to Welcome",
            |snap| {
                !snap.control_ids.contains(&(IDC_EDIT1 as i32))
                    && snap.control_ids.iter().any(|&id| id >= 1200)
            },
        );
        assert_standard_wizard_controls_and_clean_branding("MUI2 Back Welcome", &back_welcome);
        let _ = guard.kill_and_wait().expect("reap MUI2 WelcomeFinish");
    }
}
