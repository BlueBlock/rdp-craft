//! Detached Windows process spawning with strict zero handle inheritance (`bInheritHandles = FALSE`).
//!
//! Rust's `std::process::Command` passes `bInheritHandles = TRUE` on Windows whenever `Stdio::null()`
//! is configured, which causes detached background children (like `rdpcraft.exe tray`, `mstsc.exe`,
//! or `msiexec.exe`) to inherit parent PowerShell/CI stdout and stderr pipe handles and hang callers
//! waiting for pipe EOF. Calling `CreateProcessW` with `bInheritHandles = false` guarantees zero
//! inherited handles.

use std::ffi::OsStr;
use std::path::Path;

/// Spawn an executable detached from the caller with `bInheritHandles = FALSE` so long-lived
/// children never hold parent stdout/stderr pipes open.
///
/// Returns the spawned process ID (PID).
pub fn spawn_detached_no_inherit(
    exe: &Path,
    args: &[&OsStr],
    hide_console: bool,
) -> Result<u32, String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CreateProcessW, PROCESS_INFORMATION,
            STARTUPINFOW,
        };
        use windows::core::{PCWSTR, PWSTR};

        let mut app_wide: Vec<u16> = exe.as_os_str().to_string_lossy().encode_utf16().collect();
        app_wide.push(0);

        let cmd_str = build_windows_command_line(exe, args);
        let mut cmd_wide: Vec<u16> = cmd_str.encode_utf16().collect();
        cmd_wide.push(0);

        let flags = if hide_console {
            CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        } else {
            CREATE_NEW_PROCESS_GROUP
        };

        let startup = STARTUPINFOW {
            cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0),
            ..Default::default()
        };
        let mut proc_info = PROCESS_INFORMATION::default();

        unsafe {
            CreateProcessW(
                PCWSTR(app_wide.as_ptr()),
                Some(PWSTR(cmd_wide.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                None,
                PCWSTR::null(),
                &raw const startup,
                &raw mut proc_info,
            )
            .map_err(|e| format!("CreateProcessW({}) failed: {e}", exe.display()))?;

            let _ = CloseHandle(proc_info.hThread);
            let _ = CloseHandle(proc_info.hProcess);
        }

        Ok(proc_info.dwProcessId)
    }

    #[cfg(not(windows))]
    {
        let _ = (exe, args, hide_console);
        Err("Detached Windows process spawning is Windows-only".to_owned())
    }
}

/// Build a Windows `CreateProcessW` command line following Microsoft `CommandLineToArgvW` rules.
pub fn build_windows_command_line(exe: &Path, args: &[&OsStr]) -> String {
    let mut out = String::new();
    let exe_str = exe.as_os_str().to_string_lossy();
    out.push('"');
    for ch in exe_str.chars() {
        if ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');

    for arg in args {
        out.push(' ');
        append_windows_arg(&mut out, &arg.to_string_lossy());
    }
    out
}

fn append_windows_arg(out: &mut String, arg: &str) {
    let needs_quotes =
        arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..=(backslashes * 2) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_command_line_with_spaces_quotes_and_trailing_backslashes() {
        let exe = Path::new(r"C:\Program Files\RdpCraft\rdpcraft.exe");
        let cmd = build_windows_command_line(
            exe,
            &[
                OsStr::new("edit"),
                OsStr::new(r"C:\Users\Alice\My Connections\prod 01.rdp"),
                OsStr::new(r"C:\Folder With Space\"),
                OsStr::new(r#"say "hi""#),
            ],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\RdpCraft\rdpcraft.exe" edit "C:\Users\Alice\My Connections\prod 01.rdp" "C:\Folder With Space\\" "say \"hi\"""#
        );
    }
}
