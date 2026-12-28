//! Windows 11 top-level (Sparse/MSIX `IExplorerCommand`) and classic registry context menu
//! registration, inspection, and removal for `.rdp` files.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

const APPX_MANIFEST_TEMPLATE: &str =
    include_str!("../../../packaging/msix/AppxManifest.template.xml");
const STORE_LOGO_PNG: &[u8] = include_bytes!("../../../packaging/assets/StoreLogo.png");
const SQUARE_44_PNG: &[u8] = include_bytes!("../../../packaging/assets/Square44x44Logo.png");
const SQUARE_150_PNG: &[u8] = include_bytes!("../../../packaging/assets/Square150x150Logo.png");
const RDPCRAFT_ICO: &[u8] = include_bytes!("../../../packaging/assets/rdpcraft.ico");

/// Package identity name declared in `AppxManifest.template.xml`.
pub const PACKAGE_NAME: &str = "BlueBlock.RdpCraft";
/// Default dev-mode Publisher DN (valid when Windows Developer Mode is enabled).
pub const DEV_PUBLISHER: &str = "CN=BlueBlock";
/// Default local self-signed Code Signing certificate subject.
pub const SELF_SIGN_SUBJECT: &str = "CN=RdpCraft Local Shell Extension";

/// Registry path under `HKCU` / `HKLM` for the classic cascading `.rdp` verb.
pub const CLASSIC_SHELL_SUBKEY: &str = r"Software\Classes\RDP.File\shell\RdpCraft";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuScope {
    User,
    Machine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Win11PackageStatus {
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_full_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_kind: Option<String>,
    pub is_development_mode: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellMenuStatus {
    pub win11_top_level: Win11PackageStatus,
    pub classic_hkcu_registered: bool,
    pub classic_hklm_registered: bool,
    pub developer_mode_enabled: bool,
    pub native_msix_packaging: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub makeappx_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signtool_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellMenuActionResult {
    pub action: String,
    pub mode: String,
    pub dry_run: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SparseInstallOptions {
    pub bin_dir: PathBuf,
    pub stage_dir: PathBuf,
    pub dev_mode: bool,
    pub self_sign: bool,
    pub cert_thumbprint: Option<String>,
    pub dry_run: bool,
}

/// Default directory used to stage the sparse `AppxManifest.xml`, icon assets, and `.msix`.
pub fn default_sparse_stage_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local).join("RdpCraft").join("ShellPackage");
    }
    PathBuf::from(".rdpcraft-shell")
}

/// Inspect both Windows 11 top-level (Appx/Sparse) and classic registry context menu status.
pub fn shell_menu_status() -> ShellMenuStatus {
    let win11_top_level = query_win11_package_status();
    let classic_hkcu_registered = check_classic_reg(false);
    let classic_hklm_registered = check_classic_reg(true);
    let developer_mode_enabled = check_developer_mode();
    let makeappx_path = find_windows_sdk_tool("makeappx.exe").map(|p| p.display().to_string());
    let signtool_path = find_windows_sdk_tool("signtool.exe").map(|p| p.display().to_string());

    ShellMenuStatus {
        win11_top_level,
        classic_hkcu_registered,
        classic_hklm_registered,
        developer_mode_enabled,
        native_msix_packaging: cfg!(windows),
        makeappx_path,
        signtool_path,
    }
}

/// Render `AppxManifest.xml` for either a Sparse Package (`external_content = true`) or Full MSIX.
pub fn render_appx_manifest(publisher: &str, version_4part: &str, external_content: bool) -> String {
    let ext_tag = if external_content {
        "<uap10:AllowExternalContent>true</uap10:AllowExternalContent>"
    } else {
        ""
    };
    APPX_MANIFEST_TEMPLATE
        .replace("{{PUBLISHER}}", &xml_escape(publisher))
        .replace("{{VERSION}}", version_4part)
        .replace("{{ARCH}}", "x64")
        .replace("{{EXTERNAL_CONTENT_TAG}}", ext_tag)
}

/// Write `rdpcraft.ico` into `dir` if not already present so File Explorer displays the crisp icon.
pub fn ensure_icon_file(dir: &Path) -> Result<PathBuf, String> {
    let ico_path = dir.join("rdpcraft.ico");
    if !ico_path.is_file() {
        fs::write(&ico_path, RDPCRAFT_ICO)
            .map_err(|e| format!("failed to write {}: {e}", ico_path.display()))?;
    }
    Ok(ico_path)
}

/// Register the classic cascading `.rdp` context menu under `HKCU` (zero-admin) or `HKLM`.
pub fn install_classic_menu(
    scope: MenuScope,
    exe_path: &Path,
    include_sign_verb: bool,
    dry_run: bool,
) -> Result<ShellMenuActionResult, String> {
    let hive_label = match scope {
        MenuScope::User => "HKCU",
        MenuScope::Machine => "HKLM",
    };
    let mut steps = vec![format!(
        "Create cascading verb {hive_label}\\{CLASSIC_SHELL_SUBKEY} pointing to {}",
        exe_path.display()
    )];
    if include_sign_verb {
        steps.push("Include conditional 'Sign / Re-sign .rdp File' sub-verb".to_owned());
    }

    if dry_run {
        return Ok(ShellMenuActionResult {
            action: "install".to_owned(),
            mode: format!("classic ({hive_label})"),
            dry_run: true,
            message: format!("Dry-run: would register classic .rdp context menu in {hive_label}"),
            steps,
        });
    }

    #[cfg(windows)]
    {
        install_classic_menu_win32(scope, exe_path, include_sign_verb)?;
        Ok(ShellMenuActionResult {
            action: "install".to_owned(),
            mode: format!("classic ({hive_label})"),
            dry_run: false,
            message: format!("Registered classic cascading RdpCraft context menu in {hive_label}"),
            steps,
        })
    }
    #[cfg(not(windows))]
    {
        Err("classic context menu registration is Windows-only".to_owned())
    }
}

/// Register the Windows 11 top-level `IExplorerCommand` context menu via Sparse Package.
pub fn install_sparse_menu(opts: &SparseInstallOptions) -> Result<ShellMenuActionResult, String> {
    let exe_path = opts.bin_dir.join("rdpcraft.exe");
    let dll_path = opts.bin_dir.join("rdpcraft_shell_ext.dll");

    if !exe_path.is_file() {
        return Err(format!(
            "rdpcraft.exe not found in {} (build release/debug binaries first)",
            opts.bin_dir.display()
        ));
    }
    if !dll_path.is_file() {
        return Err(format!(
            "rdpcraft_shell_ext.dll not found in {} (build rdpcraft-shell-ext first)",
            opts.bin_dir.display()
        ));
    }

    let mode_count = usize::from(opts.dev_mode)
        + usize::from(opts.self_sign)
        + usize::from(opts.cert_thumbprint.is_some());
    if mode_count != 1 {
        return Err(
            "choose exactly one sparse signing mode: --dev-mode, --self-sign, or --cert-thumbprint <hex>"
                .to_owned(),
        );
    }

    let version_4part = format!("{}.0", env!("CARGO_PKG_VERSION"));
    if opts.dev_mode {
        install_sparse_dev_mode(opts, &version_4part)
    } else {
        install_sparse_signed(opts, &version_4part)
    }
}

fn install_sparse_dev_mode(
    opts: &SparseInstallOptions,
    version_4part: &str,
) -> Result<ShellMenuActionResult, String> {
    if !check_developer_mode() {
        return Err(
            "Windows Developer Mode is disabled; enable Developer Mode or use --self-sign / --cert-thumbprint"
                .to_owned(),
        );
    }
    let steps = vec![
        format!(
            "Stage loose AppxManifest.xml + Assets in {}",
            opts.stage_dir.display()
        ),
        format!(
            "Run Add-AppxPackage -Register AppxManifest.xml -ExternalLocation {}",
            opts.bin_dir.display()
        ),
    ];
    if opts.dry_run {
        return Ok(ShellMenuActionResult {
            action: "install".to_owned(),
            mode: "sparse (dev-mode)".to_owned(),
            dry_run: true,
            message: "Dry-run: would register Windows 11 top-level menu in Developer Mode"
                .to_owned(),
            steps,
        });
    }

    stage_sparse_files(&opts.stage_dir, &opts.bin_dir, DEV_PUBLISHER, version_4part)?;
    remove_existing_win11_package();
    let manifest_path = opts.stage_dir.join("AppxManifest.xml");
    run_powershell_checked(&format!(
        "Add-AppxPackage -Register {} -ExternalLocation {}",
        ps_single_quote(&manifest_path.display().to_string()),
        ps_single_quote(&opts.bin_dir.display().to_string())
    ))?;
    notify_explorer_assoc_changed();

    Ok(ShellMenuActionResult {
        action: "install".to_owned(),
        mode: "sparse (dev-mode)".to_owned(),
        dry_run: false,
        message: "Registered Windows 11 top-level RdpCraft context menu (Sparse DevMode)"
            .to_owned(),
        steps,
    })
}

fn install_sparse_signed(
    opts: &SparseInstallOptions,
    version_4part: &str,
) -> Result<ShellMenuActionResult, String> {
    let mut steps = Vec::new();
    let (publisher, sha1_thumbprint, mode_label) = if let Some(raw_thumb) = &opts.cert_thumbprint {
        let (subj, sha1) = resolve_cert_subject_and_sha1(raw_thumb)?;
        (subj, sha1, "sparse (byoc-cert)".to_owned())
    } else {
        steps.push(format!(
            "Ensure local self-signed Code Signing cert ({SELF_SIGN_SUBJECT}) exists in CurrentUser\\My"
        ));
        steps.push(
            "Ensure public certificate (.cer) is trusted in LocalMachine\\TrustedPeople (UAC prompt if not elevated)"
                .to_owned(),
        );
        if opts.dry_run {
            steps.push(
                "Pack RdpCraft-Sparse.msix natively via built-in Windows AppxPackaging.dll (zero Windows SDK)"
                    .to_owned(),
            );
            steps.push(
                "Sign RdpCraft-Sparse.msix natively via built-in Windows SignerSignEx2 + AppxSip.dll"
                    .to_owned(),
            );
            steps.push(format!(
                "Register signed sparse package with -ExternalLocation {}",
                opts.bin_dir.display()
            ));
            return Ok(ShellMenuActionResult {
                action: "install".to_owned(),
                mode: "sparse (self-sign)".to_owned(),
                dry_run: true,
                message: "Dry-run: would create/reuse local self-signed cert, trust public .cer, pack, sign, and register sparse MSIX (zero Windows SDK)".to_owned(),
                steps,
            });
        }
        let (subj, sha1) = ensure_local_self_signed_cert()?;
        (subj, sha1, "sparse (self-sign)".to_owned())
    };

    let msix_path = opts.stage_dir.join("RdpCraft-Sparse.msix");
    steps.push(format!(
        "Pack {} natively via built-in Windows AppxPackaging.dll (Publisher={publisher})",
        msix_path.display()
    ));
    steps.push(format!(
        "Sign natively with SHA-256 via SignerSignEx2 + AppxSip.dll (thumbprint {sha1_thumbprint})"
    ));
    steps.push(format!(
        "Register Add-AppxPackage -Path {} -ExternalLocation {}",
        msix_path.display(),
        opts.bin_dir.display()
    ));

    if opts.dry_run {
        return Ok(ShellMenuActionResult {
            action: "install".to_owned(),
            mode: mode_label,
            dry_run: true,
            message: "Dry-run: would pack, sign, and register Windows 11 sparse MSIX natively (zero Windows SDK)".to_owned(),
            steps,
        });
    }

    fs::create_dir_all(&opts.stage_dir)
        .map_err(|e| format!("failed to create {}: {e}", opts.stage_dir.display()))?;
    let _ = ensure_icon_file(&opts.bin_dir);

    if opts.self_sign {
        let cer_path = opts.stage_dir.join("RdpCraft-Local-Shell.cer");
        ensure_self_signed_cert_trusted(&sha1_thumbprint, &cer_path)?;
    }

    let manifest_xml = render_appx_manifest(&publisher, version_4part, true);
    crate::msix_native::pack_sparse_msix_native(
        &msix_path,
        &manifest_xml,
        &[
            ("Assets\\StoreLogo.png", "image/png", STORE_LOGO_PNG),
            ("Assets\\Square44x44Logo.png", "image/png", SQUARE_44_PNG),
            ("Assets\\Square150x150Logo.png", "image/png", SQUARE_150_PNG),
        ],
    )?;

    crate::msix_native::sign_msix_native(&msix_path, &sha1_thumbprint)?;

    remove_existing_win11_package();
    let add_res = run_powershell_checked(&format!(
        "Add-AppxPackage -Path {} -ExternalLocation {}",
        ps_single_quote(&msix_path.display().to_string()),
        ps_single_quote(&opts.bin_dir.display().to_string())
    ));
    if let Err(err) = add_res {
        return Err(format!(
            "{err}\nHint: Ensure the signing certificate ({sha1_thumbprint}) is trusted in LocalMachine\\TrustedPeople or LocalMachine\\Root."
        ));
    }

    notify_explorer_assoc_changed();

    Ok(ShellMenuActionResult {
        action: "install".to_owned(),
        mode: mode_label,
        dry_run: false,
        message: "Registered signed Windows 11 top-level RdpCraft context menu".to_owned(),
        steps,
    })
}

/// Uninstall Windows 11 top-level Appx/Sparse package and/or classic registry verbs.
pub fn uninstall_shell_menu(
    remove_sparse: bool,
    remove_classic: bool,
    scope: MenuScope,
    dry_run: bool,
) -> Result<ShellMenuActionResult, String> {
    let mut steps = Vec::new();
    if remove_sparse {
        steps.push(format!("Remove AppxPackage '{PACKAGE_NAME}' if installed"));
    }
    if remove_classic {
        let hive = match scope {
            MenuScope::User => "HKCU",
            MenuScope::Machine => "HKLM",
        };
        steps.push(format!("Delete registry tree {hive}\\{CLASSIC_SHELL_SUBKEY}"));
    }

    if dry_run {
        return Ok(ShellMenuActionResult {
            action: "uninstall".to_owned(),
            mode: "selected".to_owned(),
            dry_run: true,
            message: "Dry-run: would remove selected shell menu registrations".to_owned(),
            steps,
        });
    }

    if remove_sparse {
        remove_existing_win11_package();
    }
    if remove_classic {
        #[cfg(windows)]
        delete_classic_menu_win32(scope)?;
    }
    notify_explorer_assoc_changed();

    Ok(ShellMenuActionResult {
        action: "uninstall".to_owned(),
        mode: "selected".to_owned(),
        dry_run: false,
        message: "Removed selected RdpCraft context menu registrations".to_owned(),
        steps,
    })
}

fn stage_sparse_files(
    stage_dir: &Path,
    bin_dir: &Path,
    publisher: &str,
    version_4part: &str,
) -> Result<(), String> {
    let assets_dir = stage_dir.join("Assets");
    fs::create_dir_all(&assets_dir)
        .map_err(|e| format!("failed to create {}: {e}", assets_dir.display()))?;
    fs::write(assets_dir.join("StoreLogo.png"), STORE_LOGO_PNG)
        .map_err(|e| format!("failed writing StoreLogo.png: {e}"))?;
    fs::write(assets_dir.join("Square44x44Logo.png"), SQUARE_44_PNG)
        .map_err(|e| format!("failed writing Square44x44Logo.png: {e}"))?;
    fs::write(assets_dir.join("Square150x150Logo.png"), SQUARE_150_PNG)
        .map_err(|e| format!("failed writing Square150x150Logo.png: {e}"))?;

    let manifest = render_appx_manifest(publisher, version_4part, true);
    fs::write(stage_dir.join("AppxManifest.xml"), manifest)
        .map_err(|e| format!("failed writing AppxManifest.xml: {e}"))?;

    // Best-effort place rdpcraft.ico beside the DLL so GetIcon() resolves immediately.
    let _ = ensure_icon_file(bin_dir);
    Ok(())
}

#[cfg(windows)]
fn find_installed_win11_package_in_registry() -> Option<String> {
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_ENUMERATE_SUB_KEYS, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let sub_w = crate::gpo::to_wide_null(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
    );
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_ENUMERATE_SUB_KEYS,
            &raw mut hkey,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }

    let prefix = format!("{PACKAGE_NAME}_").to_ascii_lowercase();
    let mut found = None;
    let mut idx = 0u32;
    let mut name_buf = [0u16; 260];

    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &raw mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_SUCCESS {
            let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if key_name.to_ascii_lowercase().starts_with(&prefix) {
                found = Some(key_name);
                break;
            }
        }
        idx = idx.saturating_add(1);
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    found
}

fn query_win11_package_status() -> Win11PackageStatus {
    #[cfg(windows)]
    {
        // Fast native registry probe (<0.1ms) avoids spawning PowerShell on every editor startup
        // when the optional Win11 Sparse/Full MSIX package is not yet installed.
        let Some(reg_pkg_full) = find_installed_win11_package_in_registry() else {
            return Win11PackageStatus {
                installed: false,
                package_full_name: None,
                install_location: None,
                signature_kind: None,
                is_development_mode: false,
            };
        };

        let script = format!(
            "$p = Get-AppxPackage -Name '{PACKAGE_NAME}' -ErrorAction SilentlyContinue | Select-Object -First 1; \
             if ($p) {{ @{{ full=$p.PackageFullName; loc=$p.InstallLocation; sig=[string]$p.SignatureKind; dev=[bool]$p.IsDevelopmentMode }} | ConvertTo-Json -Compress }}"
        );
        if let Ok(out) = run_powershell_output(&script) {
            let trimmed = out.trim();
            if !trimmed.is_empty()
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            {
                return Win11PackageStatus {
                    installed: true,
                    package_full_name: val.get("full").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                    install_location: val.get("loc").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                    signature_kind: val.get("sig").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                    is_development_mode: val
                        .get("dev")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                };
            }
        }

        Win11PackageStatus {
            installed: true,
            package_full_name: Some(reg_pkg_full),
            install_location: None,
            signature_kind: None,
            is_development_mode: false,
        }
    }

    #[cfg(not(windows))]
    Win11PackageStatus {
        installed: false,
        package_full_name: None,
        install_location: None,
        signature_kind: None,
        is_development_mode: false,
    }
}

fn remove_existing_win11_package() {
    #[cfg(windows)]
    {
        let script = format!(
            "Get-AppxPackage -Name '{PACKAGE_NAME}' -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue"
        );
        let _ = run_powershell_output(&script);
    }
}

fn resolve_cert_subject_and_sha1(raw_thumb: &str) -> Result<(String, String), String> {
    let clean = rdpcraft_core::policy::normalize_thumbprint(raw_thumb);
    let script = format!(
        "$t = '{clean}'; \
         $c = Get-ChildItem Cert:\\CurrentUser\\My, Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | Where-Object {{ $_.Thumbprint -eq $t -or ([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-','') -eq $t }} | Select-Object -First 1; \
         if (-not $c) {{ throw 'Certificate not found in CurrentUser\\My or LocalMachine\\My' }}; \
         @{{ subject=$c.Subject; sha1=$c.Thumbprint }} | ConvertTo-Json -Compress"
    );
    let out = run_powershell_checked(&script)?;
    let val: serde_json::Value = serde_json::from_str(out.trim())
        .map_err(|e| format!("failed parsing certificate metadata: {e}"))?;
    let subj = val
        .get("subject")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "certificate missing Subject".to_owned())?
        .to_owned();
    let sha1 = val
        .get("sha1")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "certificate missing Thumbprint".to_owned())?
        .to_owned();
    Ok((subj, sha1))
}

fn ensure_local_self_signed_cert() -> Result<(String, String), String> {
    let script = format!(
        "$subj = '{SELF_SIGN_SUBJECT}'; \
         $c = Get-ChildItem Cert:\\CurrentUser\\My -ErrorAction SilentlyContinue | Where-Object {{ $_.Subject -eq $subj -and $_.HasPrivateKey }} | Sort-Object NotAfter -Descending | Select-Object -First 1; \
         if (-not $c) {{ \
           $c = New-SelfSignedCertificate -Type Custom -Subject $subj -KeyUsage DigitalSignature -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(10) -TextExtension @('2.5.29.37={{text}}1.3.6.1.5.5.7.3.3', '2.5.29.19={{text}}') -CertStoreLocation Cert:\\CurrentUser\\My -FriendlyName 'RdpCraft Local Shell Signing' \
         }}; \
         if (-not $c) {{ throw 'New-SelfSignedCertificate returned no certificate' }}; \
         @{{ subject=$c.Subject; sha1=$c.Thumbprint }} | ConvertTo-Json -Compress"
    );
    let out = run_powershell_checked(&script)?;
    let val: serde_json::Value = serde_json::from_str(out.trim())
        .map_err(|e| format!("failed parsing self-signed certificate metadata: {e}"))?;
    let subj = val
        .get("subject")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "self-signed cert missing Subject".to_owned())?
        .to_owned();
    let sha1 = val
        .get("sha1")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "self-signed cert missing Thumbprint".to_owned())?
        .to_owned();
    Ok((subj, sha1))
}

fn ensure_self_signed_cert_trusted(sha1_thumbprint: &str, cer_path: &Path) -> Result<(), String> {
    let clean = rdpcraft_core::policy::normalize_thumbprint(sha1_thumbprint);
    let cer_quoted = ps_single_quote(&cer_path.display().to_string());
    let script = format!(
        "$t = '{clean}'; \
         $cerPath = {cer_quoted}; \
         $already = (Test-Path ('Cert:\\LocalMachine\\TrustedPeople\\' + $t)); \
         if ($already) {{ 'TRUSTED'; exit 0 }}; \
         $c = Get-Item ('Cert:\\CurrentUser\\My\\' + $t) -ErrorAction Stop; \
         Export-Certificate -Cert $c -FilePath $cerPath -Force | Out-Null; \
         $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
         if ($isAdmin) {{ \
           Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\\LocalMachine\\TrustedPeople | Out-Null; \
           'TRUSTED' \
         }} else {{ \
           $escaped = $cerPath.Replace(\"'\", \"''\"); \
           $imp = \"`$ErrorActionPreference = 'Stop'; Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue; Import-Module PKI -ErrorAction SilentlyContinue; Import-Certificate -FilePath '$escaped' -CertStoreLocation Cert:\\LocalMachine\\TrustedPeople | Out-Null\"; \
           $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($imp)); \
           $p = Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand', $enc); \
           if ($p.ExitCode -ne 0 -or -not (Test-Path ('Cert:\\LocalMachine\\TrustedPeople\\' + $t))) {{ \
             throw 'Administrator approval is required once to trust the local self-signed certificate in LocalMachine\\TrustedPeople.' \
           }}; \
           'TRUSTED' \
         }}"
    );
    let _ = run_powershell_checked(&script)?;
    Ok(())
}

fn notify_explorer_assoc_changed() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
    }
}

/// Locate a Windows 10/11 SDK x64 tool (`makeappx.exe` or `signtool.exe`), preferring the newest kit.
pub fn find_windows_sdk_tool(exe_name: &str) -> Option<PathBuf> {
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir()
        && let Ok(entries) = fs::read_dir(kits_bin)
    {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            let candidate = ver_dir.join("x64").join(exe_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
fn check_classic_reg(is_hklm: bool) -> bool {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let root = if is_hklm {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let wide = to_wide_null(CLASSIC_SHELL_SUBKEY);
    let mut hkey = HKEY::default();
    let ok = unsafe {
        RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &raw mut hkey)
    } == ERROR_SUCCESS;
    if ok {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    ok
}

#[cfg(not(windows))]
fn check_classic_reg(_is_hklm: bool) -> bool {
    false
}

#[cfg(windows)]
fn check_developer_mode() -> bool {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let subkey = to_wide_null(r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock");
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &raw mut hkey,
        )
    } != ERROR_SUCCESS
    {
        return false;
    }

    let val_name = to_wide_null("AllowDevelopmentWithoutDevLicense");
    let mut val_type = REG_VALUE_TYPE(0);
    let mut val = 0u32;
    let mut len = 4u32;
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&raw mut val_type),
            Some((&raw mut val).cast::<u8>()),
            Some(&raw mut len),
        )
    } == ERROR_SUCCESS
        && val_type == REG_DWORD
        && val != 0;

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    ok
}

#[cfg(not(windows))]
fn check_developer_mode() -> bool {
    false
}

#[cfg(windows)]
fn install_classic_menu_win32(
    scope: MenuScope,
    exe_path: &Path,
    include_sign_verb: bool,
) -> Result<(), String> {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let root = match scope {
        MenuScope::User => HKEY_CURRENT_USER,
        MenuScope::Machine => HKEY_LOCAL_MACHINE,
    };

    let ico_spec = exe_path
        .parent()
        .and_then(|dir| ensure_icon_file(dir).ok())
        .map_or_else(
            || format!("{},0", exe_path.display()),
            |p| p.display().to_string(),
        );

    reg_set_sz(root, CLASSIC_SHELL_SUBKEY, "MUIVerb", "RdpCraft")?;
    reg_set_sz(root, CLASSIC_SHELL_SUBKEY, "SubCommands", "")?;
    reg_set_sz(root, CLASSIC_SHELL_SUBKEY, "Icon", &ico_spec)?;

    let mut sub_verbs = vec![
        ("01_launch", "Launch on Pinned Monitors", "launch"),
        ("02_edit", "Edit in RdpCraft...", "edit"),
    ];
    if include_sign_verb {
        sub_verbs.push(("03_sign", "Sign / Re-sign .rdp File", "sign"));
    }

    for (key_name, label, cli_verb) in sub_verbs {
        let sub = format!(r"{CLASSIC_SHELL_SUBKEY}\shell\{key_name}");
        let cmd_sub = format!(r"{sub}\command");
        let cmd_val = format!("\"{}\" {cli_verb} \"%1\"", exe_path.display());
        reg_set_sz(root, &sub, "MUIVerb", label)?;
        reg_set_sz(root, &sub, "Icon", &ico_spec)?;
        reg_set_sz(root, &cmd_sub, "", &cmd_val)?;
    }

    Ok(())
}

#[cfg(windows)]
fn delete_classic_menu_win32(scope: MenuScope) -> Result<(), String> {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RegDeleteTreeW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let root = match scope {
        MenuScope::User => HKEY_CURRENT_USER,
        MenuScope::Machine => HKEY_LOCAL_MACHINE,
    };
    let wide = to_wide_null(CLASSIC_SHELL_SUBKEY);
    let rc = unsafe { RegDeleteTreeW(root, PCWSTR(wide.as_ptr())) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteTreeW failed with Win32 error {}", rc.0))
    }
}

#[cfg(windows)]
fn reg_set_sz(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
    value: &str,
) -> Result<(), String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegSetValueExW,
    };
    use windows::core::PCWSTR;

    use crate::gpo::to_wide_null;

    let sub_w = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &raw mut hkey,
            None,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: Win32 {}", rc.0));
    }

    let val_w = to_wide_null(value);
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(val_w.as_ptr().cast::<u8>(), val_w.len() * 2) };
    let name_w = to_wide_null(name);
    let name_ptr = if name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(name_w.as_ptr())
    };
    let rc2 = unsafe { RegSetValueExW(hkey, name_ptr, Some(0), REG_SZ, Some(bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if rc2 != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({name}) failed: Win32 {}", rc2.0));
    }
    Ok(())
}

#[cfg(windows)]
fn run_powershell_output(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

    let wrapped = format!(
        "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue; {script}"
    );
    let encoded = encode_powershell_utf16le_base64(&wrapped);
    let ps_exe = crate::paths::system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");

    // Clear inherited PSModulePath so running from PowerShell 7 (pwsh) never breaks Windows
    // PowerShell 5.1 built-in providers such as Cert:\ and Appx.
    let out = Command::new(&ps_exe)
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW_FLAG)
        .output()
        .map_err(|e| format!("failed to launch {}: {e}", ps_exe.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_owned())
    }
}

#[cfg(windows)]
pub(crate) fn encode_powershell_utf16le_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn run_powershell_checked(script: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        run_powershell_output(script)
    }
    #[cfg(not(windows))]
    {
        let _ = script;
        Err("PowerShell Appx operations are Windows-only".to_owned())
    }
}

pub(crate) fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
