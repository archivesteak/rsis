//! Headless GUI parity verification suite using our genuine Rust `stub` binaries:
//! - Compiles `example2.nsi` (patched to `RequestExecutionLevel user` so UAC never blocks)
//!   and `Modern UI\Basic.nsi` and spawns them WITHOUT `/S` wrapped in an RAII `ProcessGuard`.
//! - Polls `EnumWindows` for up to 5 seconds to locate the visible `#32770` installer dialog
//!   matching the child PID, verifies the window title contains the installer `Name`,
//!   enumerates child controls via `EnumChildWindows` verifying standard NSIS wizard control IDs
//!   (`IDOK=1`, `IDCANCEL=2`, `IDC_BACK=3`, `IDC_CHILDRECT=1018`, plus inner page controls),
//!   and shuts the window/process down cleanly with zero orphan GUI windows.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rsis::pe::{IDCANCEL, IDC_BACK, IDC_CHILDRECT, IDC_EDIT1, IDC_INTROTEXT, IDC_TREE1, IDOK};
use common::{
    compile_nsi_file_with_rsis, compile_nsi_str_with_rsis, from_wide_nul, nsis_dir, nsis_example,
    ProcessGuard,
};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetDlgCtrlID, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
};

const GUI_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
struct FoundDialog {
    hwnd: HWND,
    title: String,
    class_name: String,
    control_ids: BTreeSet<i32>,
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
        return 1; // continue
    }
    if IsWindowVisible(hwnd) == 0 {
        return 1; // continue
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
    0 // stop enumeration
}

unsafe extern "system" fn enum_child_controls_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ids = &mut *(lparam as *mut BTreeSet<i32>);
    let ctrl_id = GetDlgCtrlID(hwnd);
    if ctrl_id != 0 {
        ids.insert(ctrl_id);
    }
    1 // continue
}

fn collect_child_control_ids(parent: HWND) -> BTreeSet<i32> {
    let mut ids = BTreeSet::new();
    unsafe {
        let ptr = (&mut ids as *mut BTreeSet<i32>) as LPARAM;
        EnumChildWindows(parent, Some(enum_child_controls_cb), ptr);
    }
    ids
}

fn poll_for_installer_dialog(
    guard: &mut ProcessGuard,
    required_inner_ctrl_id: u16,
    timeout: Duration,
) -> FoundDialog {
    let deadline = Instant::now() + timeout;
    let pid = guard.pid();
    let mut last_seen: Option<FoundDialog> = None;

    loop {
        if let Ok(Some(status)) = guard.try_wait() {
            panic!(
                "GUI installer (PID {pid}) exited prematurely with {:?} before showing expected dialog (last_seen={last_seen:?})",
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
            let control_ids = collect_child_control_ids(hwnd);
            let snapshot = FoundDialog {
                hwnd,
                title,
                class_name,
                control_ids,
            };
            if snapshot
                .control_ids
                .contains(&(required_inner_ctrl_id as i32))
                && !snapshot.title.is_empty()
            {
                return snapshot;
            }
            last_seen = Some(snapshot);
        }

        if Instant::now() >= deadline {
            if let Some(snap) = last_seen {
                return snap;
            }
            panic!(
                "timed out after {:?} waiting for visible #32770 dialog of PID {pid}",
                timeout
            );
        }

        thread::sleep(Duration::from_millis(40));
    }
}

fn assert_standard_wizard_controls(label: &str, dlg: &FoundDialog) {
    assert_eq!(
        dlg.class_name, "#32770",
        "[{label}] expected #32770 dialog class"
    );
    for (name, id) in [
        ("IDOK", IDOK as i32),
        ("IDCANCEL", IDCANCEL as i32),
        ("IDC_BACK", IDC_BACK as i32),
        ("IDC_CHILDRECT", IDC_CHILDRECT as i32),
    ] {
        assert!(
            dlg.control_ids.contains(&id),
            "[{label}] missing standard wizard control {name} ({id}); enumerated control IDs: {:?}",
            dlg.control_ids
        );
    }
}

#[test]
fn gui_example2_dialog_and_controls_parity() {
    let work = TempDir::new().expect("create work tempdir");
    let exe_path = work.path().join("example2_gui.exe");

    // Read reference example2.nsi and patch RequestExecutionLevel admin -> user so UAC never blocks
    let orig_path = nsis_example("example2.nsi");
    let orig_src = fs::read_to_string(&orig_path).expect("read example2.nsi");
    assert!(
        orig_src.contains("RequestExecutionLevel admin"),
        "expected RequestExecutionLevel admin in example2.nsi"
    );
    let patched_src = orig_src.replace(
        "RequestExecutionLevel admin",
        "RequestExecutionLevel user",
    );

    let examples_dir = nsis_dir().join("Examples");
    let (_ir, report) =
        compile_nsi_str_with_rsis(&patched_src, "example2.nsi", &examples_dir, &exe_path);

    // Spawn WITHOUT /S wrapped in RAII ProcessGuard
    let mut cmd = Command::new(&exe_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut guard = ProcessGuard::spawn(&mut cmd).unwrap_or_else(|e| {
        panic!(
            "failed to spawn example2 GUI '{}' (stub={}): {e}",
            exe_path.display(),
            report.stub_source
        )
    });

    // First page of example2.nsi is `Page components` (IDD_SELCOM -> IDC_TREE1 = 1032)
    let dlg = poll_for_installer_dialog(&mut guard, IDC_TREE1, GUI_POLL_TIMEOUT);

    assert!(
        dlg.title.contains("Example2"),
        "example2 dialog title '{}' does not contain expected installer Name 'Example2'",
        dlg.title
    );
    assert_standard_wizard_controls("example2", &dlg);
    assert!(
        dlg.control_ids.contains(&(IDC_TREE1 as i32)),
        "example2 missing components page tree control IDC_TREE1 ({IDC_TREE1}); controls: {:?}",
        dlg.control_ids
    );
    assert!(
        dlg.control_ids.contains(&(IDC_INTROTEXT as i32)),
        "example2 missing inner page intro text control IDC_INTROTEXT ({IDC_INTROTEXT}); controls: {:?}",
        dlg.control_ids
    );

    // Send WM_CLOSE and assert clean exit (no MUI_ABORTWARNING on example2.nsi)
    unsafe {
        PostMessageW(dlg.hwnd, WM_CLOSE, 0, 0);
    }
    let exit_status = guard
        .wait_timeout(CLOSE_TIMEOUT)
        .expect("wait after WM_CLOSE")
        .unwrap_or_else(|| {
            panic!("example2 GUI did not exit within {CLOSE_TIMEOUT:?} after WM_CLOSE")
        });
    // NSIS returns exit code 1 (user cancelled) or 0 on WM_CLOSE
    let code = exit_status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 1,
        "unexpected exit code {code} after WM_CLOSE on example2 GUI"
    );
}

#[test]
fn gui_modern_ui_basic_dialog_and_controls_parity() {
    let work = TempDir::new().expect("create work tempdir");
    let exe_path = work.path().join("mui_basic_gui.exe");

    // Modern UI\Basic.nsi already sets `RequestExecutionLevel user`
    let script = nsis_example(r"Modern UI\Basic.nsi");
    let (_ir, report) = compile_nsi_file_with_rsis(&script, &exe_path);

    // Spawn WITHOUT /S wrapped in RAII ProcessGuard
    let mut cmd = Command::new(&exe_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut guard = ProcessGuard::spawn(&mut cmd).unwrap_or_else(|e| {
        panic!(
            "failed to spawn Modern UI Basic GUI '{}' (stub={}): {e}",
            exe_path.display(),
            report.stub_source
        )
    });

    // First page of Modern UI\Basic.nsi is MUI_PAGE_LICENSE (IDD_LICENSE -> IDC_EDIT1 = 1000)
    let dlg = poll_for_installer_dialog(&mut guard, IDC_EDIT1, GUI_POLL_TIMEOUT);

    assert!(
        dlg.title.contains("Modern UI Test"),
        "Modern UI Basic dialog title '{}' does not contain expected Name 'Modern UI Test'",
        dlg.title
    );
    assert_standard_wizard_controls("Modern UI Basic", &dlg);
    assert!(
        dlg.control_ids.contains(&(IDC_EDIT1 as i32)),
        "Modern UI Basic missing license RichEdit control IDC_EDIT1 ({IDC_EDIT1}); controls: {:?}",
        dlg.control_ids
    );
    assert!(
        dlg.control_ids.contains(&(IDC_INTROTEXT as i32)),
        "Modern UI Basic missing inner page intro text IDC_INTROTEXT ({IDC_INTROTEXT}); controls: {:?}",
        dlg.control_ids
    );

    // Modern UI\Basic.nsi defines MUI_ABORTWARNING, which pops a confirmation MessageBox on
    // WM_CLOSE; terminate cleanly via ProcessGuard so no modal dialog blocks headless execution.
    let status = guard
        .kill_and_wait()
        .expect("ProcessGuard::kill_and_wait should reap Modern UI Basic process");
    assert!(
        guard.try_wait().expect("try_wait after kill").is_none(),
        "process should already be reaped (status={status:?})"
    );
}
