//! Minimal console-subsystem shim (distributed as `rdpcraft.com` next to `rdpcraft.exe`).
//!
//! Because Windows `PATHEXT` resolves `.COM` before `.EXE`, typing `rdpcraft ...` in PowerShell,
//! CMD, Intune scripts, or agent shells runs this shim synchronously with native stdout/stderr
//! piping and exit codes, while double-clicking or Explorer invoking `rdpcraft.exe` directly never
//! flashes a console window.

use std::env;
use std::process::{Command, ExitCode, Stdio};

fn main() -> ExitCode {
    let Ok(self_exe) = env::current_exe() else {
        eprintln!("rdpcraft.com: unable to locate current executable path");
        return ExitCode::from(2);
    };
    let Some(dir) = self_exe.parent() else {
        eprintln!("rdpcraft.com: executable has no parent directory");
        return ExitCode::from(2);
    };
    let target = dir.join("rdpcraft.exe");

    let status = Command::new(&target)
        .args(env::args_os().skip(1))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(s) => {
            let code = s.code().unwrap_or(2);
            ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(2))
        }
        Err(err) => {
            eprintln!("rdpcraft.com: failed to launch {}: {err}", target.display());
            ExitCode::from(2)
        }
    }
}
