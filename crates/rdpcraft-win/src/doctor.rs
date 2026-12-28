//! Endpoint health checks for `rdpcraft doctor [--json]` and Intune Proactive Remediations.

use serde::{Deserialize, Serialize};

use crate::displays::enumerate_displays;
use crate::gpo::load_effective_policy;
use crate::paths::system32_exe;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
    pub overall: CheckStatus,
}

impl DoctorReport {
    /// Deterministic exit code for Intune / CI / scripts: `0` ok, `1` warning, `2` error.
    pub fn exit_code(&self) -> i32 {
        match self.overall {
            CheckStatus::Ok => 0,
            CheckStatus::Warning => 1,
            CheckStatus::Error => 2,
        }
    }
}

/// Run all read-only endpoint readiness checks.
pub fn run_doctor() -> DoctorReport {
    let mut checks = Vec::new();

    // 1. mstsc.exe
    let mstsc = system32_exe("mstsc.exe");
    checks.push(if mstsc.is_file() {
        DoctorCheck {
            id: "mstsc".to_owned(),
            status: CheckStatus::Ok,
            summary: "Windows Remote Desktop client (mstsc.exe) found".to_owned(),
            detail: Some(mstsc.display().to_string()),
        }
    } else {
        DoctorCheck {
            id: "mstsc".to_owned(),
            status: CheckStatus::Error,
            summary: "mstsc.exe was not found in System32".to_owned(),
            detail: Some(mstsc.display().to_string()),
        }
    });

    // 2. rdpsign.exe
    let rdpsign = system32_exe("rdpsign.exe");
    checks.push(if rdpsign.is_file() {
        DoctorCheck {
            id: "rdpsign".to_owned(),
            status: CheckStatus::Ok,
            summary: "Windows RDP signing utility (rdpsign.exe) found".to_owned(),
            detail: Some(rdpsign.display().to_string()),
        }
    } else {
        DoctorCheck {
            id: "rdpsign".to_owned(),
            status: CheckStatus::Warning,
            summary: "rdpsign.exe was not found in System32 (optional .rdp signing unavailable)"
                .to_owned(),
            detail: Some(rdpsign.display().to_string()),
        }
    });

    // 3. Edge WebView2 Runtime (needed for Slice 3 on-demand editor)
    checks.push(check_webview2_runtime());

    // 4. Display enumeration
    match enumerate_displays() {
        Ok(displays) if !displays.is_empty() => checks.push(DoctorCheck {
            id: "displays".to_owned(),
            status: CheckStatus::Ok,
            summary: format!("Detected {} active display(s)", displays.len()),
            detail: None,
        }),
        Ok(_) => checks.push(DoctorCheck {
            id: "displays".to_owned(),
            status: CheckStatus::Warning,
            summary: "No active displays detected (headless session)".to_owned(),
            detail: None,
        }),
        Err(err) => checks.push(DoctorCheck {
            id: "displays".to_owned(),
            status: CheckStatus::Error,
            summary: "Display enumeration failed".to_owned(),
            detail: Some(err.to_string()),
        }),
    }

    // 5. GPO & User Config
    let loaded = load_effective_policy();
    if let Some(warn) = loaded.user_config_warning {
        checks.push(DoctorCheck {
            id: "policy".to_owned(),
            status: CheckStatus::Warning,
            summary: "User config could not be parsed; falling back to GPO/defaults".to_owned(),
            detail: Some(warn),
        });
    } else {
        let gpo_active = loaded.effective.any_gpo_enforced();
        checks.push(DoctorCheck {
            id: "policy".to_owned(),
            status: CheckStatus::Ok,
            summary: if gpo_active {
                "Group Policy overrides active and valid".to_owned()
            } else {
                "No Group Policy overrides set (using user/default config)".to_owned()
            },
            detail: None,
        });
    }

    // 6. Configured signing certificate presence in Windows Cert Store (if configured)
    if let Some(thumb) = loaded.effective.rdp_sign_cert_thumbprint.value.as_deref() {
        checks.push(check_signing_cert_present(thumb));
    } else {
        checks.push(DoctorCheck {
            id: "signing_cert".to_owned(),
            status: CheckStatus::Ok,
            summary: "No signing certificate thumbprint configured (optional)".to_owned(),
            detail: None,
        });
    }

    // 7. Context menu status (classic HKCU/HKLM baseline; Win11 sparse/MSIX arrives in Slice 2)
    checks.push(check_shell_menu_status());

    let overall = if checks.iter().any(|c| c.status == CheckStatus::Error) {
        CheckStatus::Error
    } else if checks.iter().any(|c| c.status == CheckStatus::Warning) {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    };

    DoctorReport { checks, overall }
}

#[cfg(windows)]
fn check_webview2_runtime() -> DoctorCheck {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::{reg_read_string, to_wide_null};

    const CANDIDATES: &[(bool, &str)] = &[
        (
            true,
            r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            true,
            r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            false,
            r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
    ];

    for &(is_hklm, path) in CANDIDATES {
        let root = if is_hklm {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        };
        let wide = to_wide_null(path);
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &raw mut hkey)
        };
        if rc == ERROR_SUCCESS {
            let ver = reg_read_string(hkey, "pv");
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if let Some(v) = ver.filter(|s| s != "0.0.0.0") {
                return DoctorCheck {
                    id: "webview2".to_owned(),
                    status: CheckStatus::Ok,
                    summary: format!("Microsoft Edge WebView2 Runtime detected (v{v})"),
                    detail: None,
                };
            }
        }
    }

    DoctorCheck {
        id: "webview2".to_owned(),
        status: CheckStatus::Warning,
        summary: "Microsoft Edge WebView2 Runtime not detected (CLI/tray work; GUI editor requires WebView2)".to_owned(),
        detail: None,
    }
}

#[cfg(not(windows))]
fn check_webview2_runtime() -> DoctorCheck {
    DoctorCheck {
        id: "webview2".to_owned(),
        status: CheckStatus::Warning,
        summary: "WebView2 check is Windows-only".to_owned(),
        detail: None,
    }
}

#[cfg(windows)]
fn check_signing_cert_present(thumbprint_hex: &str) -> DoctorCheck {
    use windows::Win32::Security::Cryptography::{
        CERT_SYSTEM_STORE_CURRENT_USER_ID, CERT_SYSTEM_STORE_LOCAL_MACHINE_ID,
        CERT_SYSTEM_STORE_LOCATION_SHIFT,
    };

    let Some(target_bytes) = decode_hex(thumbprint_hex) else {
        return DoctorCheck {
            id: "signing_cert".to_owned(),
            status: CheckStatus::Error,
            summary: "Configured RdpSignCertThumbprint is not valid hex".to_owned(),
            detail: None,
        };
    };

    let locations = [
        (
            "CurrentUser\\My",
            CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT,
        ),
        (
            "LocalMachine\\My",
            CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT,
        ),
    ];

    for (label, loc_flag) in locations {
        if store_contains_thumbprint(loc_flag, &target_bytes) {
            return DoctorCheck {
                id: "signing_cert".to_owned(),
                status: CheckStatus::Ok,
                summary: format!("Configured signing certificate found in {label}"),
                detail: None,
            };
        }
    }

    DoctorCheck {
        id: "signing_cert".to_owned(),
        status: CheckStatus::Warning,
        summary: "Configured RdpSignCertThumbprint was not found in CurrentUser\\My or LocalMachine\\My".to_owned(),
        detail: None,
    }
}

#[cfg(windows)]
fn store_contains_thumbprint(loc_flag: u32, target_bytes: &[u8]) -> bool {
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
        CERT_SHA256_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
        CERT_STORE_READONLY_FLAG, CRYPT_INTEGER_BLOB, CertCloseStore, CertEnumCertificatesInStore,
        CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
        CertOpenStore, X509_ASN_ENCODING,
    };

    let store_name: Vec<u16> = "MY".encode_utf16().chain(std::iter::once(0)).collect();
    let flags = CERT_OPEN_STORE_FLAGS(
        loc_flag | CERT_STORE_OPEN_EXISTING_FLAG.0 | CERT_STORE_READONLY_FLAG.0,
    );
    let Ok(store) = (unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            flags,
            Some(store_name.as_ptr().cast()),
        )
    }) else {
        return false;
    };

    let found = if target_bytes.len() == 20 {
        let mut hash_buf = target_bytes.to_vec();
        let blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(hash_buf.len()).unwrap_or(0),
            pbData: hash_buf.as_mut_ptr(),
        };
        let ctx = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some((&raw const blob).cast()),
                None,
            )
        };
        if ctx.is_null() {
            false
        } else {
            unsafe {
                let _ = CertFreeCertificateContext(Some(ctx));
            }
            true
        }
    } else if target_bytes.len() == 32 {
        let mut matched = false;
        let mut prev: *const CERT_CONTEXT = std::ptr::null();
        loop {
            let next = unsafe {
                CertEnumCertificatesInStore(
                    store,
                    if prev.is_null() { None } else { Some(prev) },
                )
            };
            if next.is_null() {
                break;
            }
            let mut hash = [0u8; 32];
            let mut len = 32u32;
            let ok = unsafe {
                CertGetCertificateContextProperty(
                    next,
                    CERT_SHA256_HASH_PROP_ID,
                    Some(hash.as_mut_ptr().cast()),
                    &raw mut len,
                )
            };
            if ok.is_ok() && len == 32 && hash == target_bytes {
                matched = true;
                unsafe {
                    let _ = CertFreeCertificateContext(Some(next));
                }
                break;
            }
            prev = next;
        }
        matched
    } else {
        false
    };

    unsafe {
        let _ = CertCloseStore(Some(store), 0);
    }

    found
}

#[cfg(not(windows))]
fn check_signing_cert_present(_thumbprint_hex: &str) -> DoctorCheck {
    DoctorCheck {
        id: "signing_cert".to_owned(),
        status: CheckStatus::Warning,
        summary: "Certificate store check is Windows-only".to_owned(),
        detail: None,
    }
}

#[cfg(windows)]
fn check_shell_menu_status() -> DoctorCheck {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let key_path = to_wide_null(r"Software\Classes\RDP.File\shell\RdpCraft");
    let mut hkey = HKEY::default();
    let hkcu_ok = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(key_path.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut hkey,
        )
    } == ERROR_SUCCESS;
    if hkcu_ok {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }

    let hklm_ok = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut hkey,
        )
    } == ERROR_SUCCESS;
    if hklm_ok {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }

    if hklm_ok || hkcu_ok {
        DoctorCheck {
            id: "shell_menu".to_owned(),
            status: CheckStatus::Ok,
            summary: format!(
                "Classic .rdp context menu registered ({})",
                if hklm_ok { "HKLM" } else { "HKCU" }
            ),
            detail: None,
        }
    } else {
        DoctorCheck {
            id: "shell_menu".to_owned(),
            status: CheckStatus::Ok,
            summary: "Context menu not registered yet (available via Slice 2 shell-menu setup)"
                .to_owned(),
            detail: None,
        }
    }
}

#[cfg(not(windows))]
fn check_shell_menu_status() -> DoctorCheck {
    DoctorCheck {
        id: "shell_menu".to_owned(),
        status: CheckStatus::Ok,
        summary: "Shell context menu check is Windows-only".to_owned(),
        detail: None,
    }
}

#[cfg(windows)]
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if !clean.len().is_multiple_of(2) || clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let hex_str = std::str::from_utf8(pair).ok()?;
        let byte = u8::from_str_radix(hex_str, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}
