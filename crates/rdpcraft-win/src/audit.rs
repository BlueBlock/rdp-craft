//! Zero-secret operational audit logging to local JSONL and optional Windows Application Event Log.
//!
//! All free-text messages pass through `rdpcraft_core::redact::scrub_free_text` before recording so
//! private IPs, usernames, cert thumbprints, and local user profile paths are never leaked to logs.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rdpcraft_core::policy::EffectivePolicy;
use rdpcraft_core::redact::scrub_free_text;
use serde::Serialize;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLevel {
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl AuditLevel {
    pub fn from_policy_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" => Self::Debug,
            "warn" | "warning" => Self::Warn,
            "error" => Self::Error,
            _ => Self::Info,
        }
    }
}

#[derive(Debug, Serialize)]
struct JsonlRecord<'a> {
    ts_unix_s: u64,
    level: AuditLevel,
    event_id: u32,
    event: &'a str,
    message: &'a str,
}

/// Return `%LOCALAPPDATA%\RdpCraft\logs\rdpcraft.jsonl`.
pub fn audit_log_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local)
            .join("RdpCraft")
            .join("logs")
            .join("rdpcraft.jsonl");
    }
    PathBuf::from(".rdpcraft-logs").join("rdpcraft.jsonl")
}

/// Emit a scrubbed operational audit event honoring `LogLevel` and `AuditEventLogEnabled`.
pub fn emit_audit_event(
    policy: &EffectivePolicy,
    level: AuditLevel,
    event_id: u32,
    event: &str,
    raw_message: &str,
) {
    let min_level = AuditLevel::from_policy_str(&policy.log_level.value);
    if level < min_level {
        return;
    }

    let safe_msg = scrub_free_text(raw_message);
    write_local_jsonl(level, event_id, event, &safe_msg);

    if policy.audit_event_log_enabled.value {
        #[cfg(windows)]
        write_windows_event_log(level, event_id, event, &safe_msg);
    }
}

fn write_local_jsonl(level: AuditLevel, event_id: u32, event: &str, message: &str) {
    let path = audit_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() >= MAX_LOG_BYTES
    {
        let rotated = path.with_extension("jsonl.1");
        let _ = fs::rename(&path, rotated);
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let rec = JsonlRecord {
        ts_unix_s: ts,
        level,
        event_id,
        event,
        message,
    };

    if let Ok(line) = serde_json::to_string(&rec)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

#[cfg(windows)]
fn write_windows_event_log(level: AuditLevel, event_id: u32, event: &str, message: &str) {
    use windows::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
        EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let source = to_wide_null("RdpCraft");
    let Ok(handle) = (unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) })
    else {
        return;
    };

    let ev_type = match level {
        AuditLevel::Error => EVENTLOG_ERROR_TYPE,
        AuditLevel::Warn => EVENTLOG_WARNING_TYPE,
        AuditLevel::Info | AuditLevel::Debug => EVENTLOG_INFORMATION_TYPE,
    };
    let text = format!("[{event}] {message}");
    let wide = to_wide_null(&text);
    let strings = [PCWSTR(wide.as_ptr())];

    unsafe {
        let _ = ReportEventW(
            handle,
            ev_type,
            0,
            event_id,
            None,
            0,
            Some(&strings),
            None,
        );
        let _ = DeregisterEventSource(handle);
    }
}
