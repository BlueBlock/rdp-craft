# RdpCraft

**Windows `.rdp` file editor, drift-proof physical monitor anchor, Win11 top-level context menu, and zero-backend Enterprise GPO launcher** — built in Rust.

[![CI](https://github.com/BlueBlock/rdp-craft/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BlueBlock/rdp-craft/actions/workflows/ci.yml)
[![CodeQL](https://github.com/BlueBlock/rdp-craft/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/BlueBlock/rdp-craft/actions/workflows/codeql.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

![RdpCraft visual .rdp editor and monitor pinning canvas (Dark Mode)](docs/screenshots/editor-dark.png)

---

## Highlights

- **Lossless `.rdp` engine:** Reads and writes UTF-16 LE BOM and UTF-8 `.rdp` files while preserving unknown keys, ordering, and `signature:s:` / `signscope:s:` integrity. Never injects non-Microsoft keys into `.rdp` files.
- **Drift-proof monitor pinning:** Identifies physical monitors via Win32 `QueryDisplayConfig` (CCD / EDID / `monitorDevicePath`) + `EnumDisplayMonitors`, validates Windows' shared-edge contiguity rule, preserves remote-primary ordering, and resolves live `mstsc /l` IDs right before launch.
- **On-demand offline WebView2 visual editor:** Native Windows 11 styling (`Segoe UI Variable`, automatic Dark/Light + Mica titlebar, 100% bundled offline with zero third-party CDNs) with a proportional live SVG monitor canvas, **Connections** quick-switcher (`Ctrl+Shift+O`) across recent, pinned, and watched `.rdp` files, **Identify Monitors** screen flash, drive-letter redirection picker, client-side RemoteApp editor, live raw `.rdp` diff preview, signature inspector, and `.rdp` linter. Zero WebView2 process runs during CLI, `launch`, `sync`, or `tray`.
- **Windows 11 top-level context menu (`RdpCraft ▸`):** Native `IExplorerCommand` + `IEnumExplorerCommand` COM DLL (`rdpcraft_shell_ext.dll`) scoped strictly to `.rdp` files — *Launch on Pinned Monitors*, *Edit in RdpCraft…*, and conditional *Sign / Re-sign `.rdp` File*.
- **Lightweight pure-Win32 tray watcher (`rdpcraft tray`):** Handles DisplayPort wake / sleep / dock monitor shuffles (`WM_DISPLAYCHANGE` + `WM_POWERBROADCAST` settle debounce), includes a cascading **Quick Launch ▸** submenu for your pinned, recent, and watched `.rdp` files, auto-syncs watched `.rdp` folders, snaps drifted single-monitor `mstsc.exe` (`TscShellContainerClass`) windows back (leaving seamless `RAIL_WINDOW` RemoteApps untouched), and offers 1-click multi-monitor seamless reconnect. Start, stop, or toggle Windows sign-in startup directly from the editor's **Tray Watcher** modal or `rdpcraft tray --start|--stop|--autostart on|off` (honoring GPO `TrayAutoStart`).
- **Enterprise & GPO ready (zero custom admin backend):** WiX `.msi` for silent AD GPO Software Installation (`msiexec /qn`), Full & Sparse `.msix` templates, self-contained `HKLM` + `HKCU` Group Policy `.admx`/`.adml` templates, cert-rotation-safe `rdpsign.exe` support (April 2026 KB5083769 / KB5082200), optional scrubbed Windows Application Event Log audit events, and `rdpcraft doctor --json` for Intune Proactive Remediations.
- **First-class CLI (`--json`, `--dry-run`, exit codes `0`/`1`/`2`):** Paired with a tiny `rdpcraft.com` console shim so PowerShell, CMD, Intune scripts, and agent shells get native stdout/stderr piping while GUI/Explorer/tray launches never flash a console window.
- **Privacy & stewardship:** 100% local `.rdp` editing, zero telemetry/analytics, zero cloud AI SDKs or API keys, zero credential storage (Windows Credential Manager stays authoritative), zero third-party CDNs, and an optional 24h cached update check + opt-in SHA-256 verified MSI updater (`rdpcraft update --install` or in-app **Install Update**; never runs automatically in CLI/`launch`/`tray`; fully controllable via GPO `DisableUpdateCheck=1`, `DisableSelfUpdate=1`, or internal `UpdateFeedUrl`). See [SECURITY.md — Ownership & Supply-Chain Stewardship](SECURITY.md#ownership--supply-chain-stewardship).

---

## Screenshots

| Light Mode (Native Windows 11 Chrome) | Background Tray Watcher Modal |
|---|---|
| ![RdpCraft editor in Light Mode](docs/screenshots/editor-light.png) | ![RdpCraft Background Tray Watcher modal](docs/screenshots/editor-tray-modal.png) |

<details>
  <summary>Windows 11 Top-Level <code>.rdp</code> Context Menu (<code>RdpCraft ▸</code>, zero Windows SDK required)</summary>

![Windows 11 top-level RdpCraft context menu on .rdp files](docs/screenshots/win11-context-menu.png)

</details>

---

## Distribution & Installation Modes

All three distribution modes ship the exact same Rust binaries (`rdpcraft.exe`, `rdpcraft.com`, `rdpcraft_shell_ext.dll`, `rdpcraft.ico`) and build with 100% open-source / Windows SDK tooling. Official release archives on GitHub Releases include `SHA256SUMS` and GitHub SLSA build provenance attestations.

| Mode | Release Artifact | Best For | Windows 11 Top-Level Menu |
|---|---|---|---|
| **1. Full MSIX** | `RdpCraft-<ver>-x64.msix` | Microsoft Store / SignPath / Intune `Add-AppxProvisionedPackage` | Native out of the box |
| **2. Enterprise / BYOC + WiX `.msi`** | `RdpCraft-<ver>-x64.msi` + `RdpCraft-<ver>-x64-sparse.msix` | Classic AD GPO Software Installation (`msiexec /qn`), Store-blocked Enterprise PKI (ADCS), & personal self-signed Win11 setups | Supported via internal-CA or self-signed sparse/full `.msix`; classic `HKLM` menu always registered as baseline |
| **3. Portable ZIP** | `RdpCraft-<ver>-windows-x64-portable.zip` | No-admin / locked-down endpoints & USB toolkits | Zero-admin `HKCU` classic menu fallback (*Show more options* on Win11; top-level on Win10) |

### Mode 1 — Full MSIX (Intune / Store / SignPath)

Install a signed Full `.msix` per-user or provision machine-wide (all users) via Intune / SCCM:

```powershell
# Per-user install
Add-AppxPackage -Path .\RdpCraft-0.1.11-x64.msix

# Machine-wide provisioning (elevated / Intune / MDT)
Add-AppxProvisionedPackage -Online -PackagePath .\RdpCraft-0.1.11-x64.msix -SkipLicense
```

To re-pack and sign a Full `.msix` with your organization's internal Code Signing certificate (automatically matching `Publisher` to the certificate Subject DN):

```powershell
.\packaging\msix\Build-Msix.ps1 -Mode Full -CertThumbprint <SHA256_OR_SHA1_THUMBPRINT>
# Or with a PFX file (reads password from -PfxPassword or $env:MSIX_PFX_PASSWORD):
.\packaging\msix\Build-Msix.ps1 -Mode Full -PfxPath .\corp-signing.pfx
```

### Mode 2 — Enterprise WiX `.msi` & BYOC Sparse `.msix`

Deploy silently via Active Directory GPO Software Installation, Intune Win32/LOB, or SCCM:

```powershell
msiexec /i RdpCraft-0.1.11-x64.msi /qn /norestart
```

The MSI installs to `%ProgramFiles%\RdpCraft`, appends the install directory to system `PATH`, and registers the classic `HKLM` cascading `.rdp` context menu baseline.

To add the **Windows 11 top-level cascading menu (`RdpCraft ▸`)** on top of an MSI or portable install (**zero Windows SDK required** — RdpCraft packs and signs the sparse MSIX natively via built-in Windows `AppxPackaging.dll` and `SignerSignEx2`, or click **Win11 Menu** in the editor footer):

```powershell
# Enterprise PKI / ADCS Code Signing cert (auto-templates Publisher from cert Subject)
rdpcraft shell-menu install --mode sparse --cert-thumbprint <SHA256_OR_SHA1_THUMBPRINT>

# Personal workstation: generate/reuse a local self-signed Code Signing cert (zero Windows SDK, zero Developer Mode)
rdpcraft shell-menu install --mode sparse --self-sign

# Developer workstation (Windows Developer Mode enabled; zero cert required)
rdpcraft shell-menu install --mode sparse --dev-mode

# Or pre-build a signed sparse .msix centrally for fleet deployment:
.\packaging\msix\Build-Msix.ps1 -Mode Sparse -CertThumbprint <SHA256_OR_SHA1_THUMBPRINT>
Add-AppxPackage -Path .\RdpCraft-0.1.11-x64-sparse.msix -ExternalLocation "C:\Program Files\RdpCraft"
```

### Mode 3 — Portable ZIP (Zero-Admin)

Extract `RdpCraft-<ver>-windows-x64-portable.zip` to any writable folder and optionally register the zero-admin `HKCU` cascading `.rdp` context menu:

```powershell
.\rdpcraft shell-menu install --mode classic --scope user
.\rdpcraft doctor --json
```

---

## Enterprise Group Policy (ADMX / ADML) Rollout

Download `RdpCraft-GPO-Templates.zip` from GitHub Releases (or copy from [`packaging/gpo/`](packaging/gpo/)). The template is 100% self-contained (zero external `Windows.admx` dependencies) and supports **both** Computer Configuration and User Configuration (`class="Both"`).

1. **Active Directory Central Store:** Copy `RdpCraft.admx` to `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\` and `en-US\RdpCraft.adml` to `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\en-US\`.
2. **Local Group Policy (`gpedit.msc`):** Copy `RdpCraft.admx` to `C:\Windows\PolicyDefinitions\` and `en-US\RdpCraft.adml` to `C:\Windows\PolicyDefinitions\en-US\`.
3. **Microsoft Intune:** Upload `RdpCraft.admx` and `en-US\RdpCraft.adml` under **Devices → Configuration → Import ADMX**.
4. Configure policies under **Computer Configuration** or **User Configuration → Administrative Templates → RdpCraft**.

**Policy & Binding Precedence:**
`HKLM\Software\Policies\RdpCraft` (Computer GPO) → `HKCU\Software\Policies\RdpCraft` (User GPO) → `%APPDATA%\RdpCraft\config.toml` / `bindings.toml` → adjacent `<file>.rdp.toml` portable sidecar → raw `.rdp` defaults.

| Policy Value Name | Registry Type | Purpose |
|---|---|---|
| `RdpSignCertThumbprint` | `REG_SZ` | SHA-256 (recommended) or SHA-1 cert thumbprint passed to `rdpsign.exe`; unlocks the conditional Win11 Explorer *Sign / Re-sign* verb |
| `AllowedSigningThumbprints` | `REG_MULTI_SZ` | Accepted thumbprints for zero-downtime corporate signing cert rotation |
| `RequireSignedRdp` | `REG_DWORD` | Block modifying or stripping valid `.rdp` signatures without valid re-signing (April 2026 KB5083769 / KB5082200 compliance) |
| `DisplayKeysOnly` | `REG_DWORD` | Lock editor & sync strictly to display/monitor placement keys (forbids editing hosts, gateways, or redirection) |
| `EnforcedRdpKeys` | `REG_MULTI_SZ` | Mandatory native `key:type:value` baselines enforced during lint/save (e.g., `enablecredsspsupport:i:1`) |
| `DefaultTemplatePath` | `REG_SZ` | Read-only local or UNC `.rdp` template (e.g., NETLOGON/DFS) seeded by `rdpcraft new` |
| `WatchedDirectories` | `REG_MULTI_SZ` | Managed folders auto-synced by `rdpcraft sync` and `rdpcraft tray` on display topology changes |
| `TrayAutoStart` | `REG_DWORD` | Control automatic startup policy for the pure-Win32 tray watcher |
| `DisableLiveWindowMove` | `REG_DWORD` | Disable automatic `SetWindowPlacement` snap-back of drifted single-monitor `mstsc.exe` windows |
| `DisableAiPromptCopy` | `REG_DWORD` | Hide the local clipboard *Copy AI Prompt* button in the UI and disable `rdpcraft inspect --ai-prompt` |
| `AuditEventLogEnabled` | `REG_DWORD` | Write scrubbed zero-secret operational events (source `RdpCraft`) to the Windows Application Event Log (WEF/EDR/SIEM ready) |
| `LogLevel` | `REG_SZ` | Minimum audit verbosity (`debug`, `info`, `warn`, `error`) |
| `DisableUpdateCheck` | `REG_DWORD` | Disable the passive 24h editor update check, hide *Check for Updates*, and block `rdpcraft update` (recommended for air-gapped or Intune/SCCM-managed fleets) |
| `DisableSelfUpdate` | `REG_DWORD` | Disable the opt-in **Install Update** button and `rdpcraft update --install` MSI downloads while still allowing passive update notifications |
| `UpdateFeedUrl` | `REG_SZ` | Override the default GitHub Releases check with an internal corporate JSON manifest URL (honors corporate proxies & ADCS Trusted Roots via native WinHTTP) |

<details>
  <summary>Custom Enterprise <code>UpdateFeedUrl</code> JSON manifest format</summary>

Host a static UTF-8 JSON file on any internal HTTPS server (e.g., `https://updates.example.invalid/rdpcraft/latest.json`) and point `UpdateFeedUrl` at it via GPO. RdpCraft never downloads or executes installers in the background. For notify-only rollouts, omit `msi_url` (or set `DisableSelfUpdate=1`); to enable opt-in 1-click installation from an internal server, include both `msi_url` and `msi_sha256` (or `sha256sums_url`):

```json
{
  "version": "0.2.0",
  "release_url": "https://updates.example.invalid/rdpcraft/v0.2.0",
  "msi_url": "https://updates.example.invalid/rdpcraft/RdpCraft-0.2.0-x64.msi",
  "msi_sha256": "<64-char-lowercase-sha256-hex>",
  "winget_id": "BlueBlock.RdpCraft",
  "notes_summary": "Approved internal release — deploy via Software Center or Intune."
}
```

</details>

Verify effective policy and endpoint readiness anytime (ideal for Intune Proactive Remediations):

```powershell
rdpcraft policy --json
rdpcraft doctor --json
```

---

## CLI Reference

Every read/lint/sync/diagnostic command supports `--json` and deterministic exit codes:
- `0` — Clean / succeeded
- `1` — Warning / lint findings / drift detected
- `2` — Error / invalid arguments / policy violation

| Command | Description |
|---|---|
| `rdpcraft displays [--json]` | Enumerate live physical displays (`QueryDisplayConfig` + `EnumDisplayMonitors`), EDID/device paths, DPI, contiguity, and exact `mstsc /l` IDs |
| `rdpcraft inspect <file.rdp> [--json] [--scrub] [--ai-prompt]` | Inspect parsed keys, RemoteApp mode, effective monitor binding, and signature/`signscope` status; `--scrub` prints a redacted share-safe report; `--ai-prompt` wraps it in a prompt-injection-hardened BYO-Agent prompt |
| `rdpcraft lint <file.rdp> [--json] [--offline]` | Lint an `.rdp` file for non-contiguous monitors, `selectedmonitors` without `use multimon:i:1`, mixed DPI, off-screen `winposstr`, broad `drivestoredirect`, RemoteApp issues, and GPO `EnforcedRdpKeys` violations |
| `rdpcraft launch <file.rdp> [--dry-run] [--json]` | Resolve pinned physical monitors to live `mstsc /l` IDs and launch `mstsc.exe` |
| `rdpcraft edit <file.rdp>` | Open the `.rdp` file in the on-demand offline WebView2 visual editor |
| `rdpcraft new [path]` | Open the editor seeded with a new `.rdp` file (from corporate `DefaultTemplatePath` or `Default.rdp`) |
| `rdpcraft sign <file.rdp> [--thumbprint <hex>] [--dry-run]` | Sign or re-sign an `.rdp` file via Windows `rdpsign.exe /v /sha256 <thumbprint>` |
| `rdpcraft sync [--dir <path>]... [--include-bound] [--dry-run] [--json]` | Headless batch sync of watched and pinned `.rdp` files against live displays (respecting signed-file & GPO rules) |
| `rdpcraft tray [--debounce-ms <ms>] [--status\|--start\|--stop\|--autostart on\|off\|--hotkeys on\|off] [--json]` | Run the pure-Win32 system-tray watcher (`WM_DISPLAYCHANGE` + wake debounce, default `2000 ms`, zero idle WebView2), manage sign-in startup, toggle global RDP move hotkeys (`Ctrl+Alt+Shift+Left/Right`), or move active sessions from the tray menu |
| `rdpcraft sessions [--json]` | Inspect active full-desktop `mstsc.exe` (`TscShellContainerClass`) windows, fullscreen/multi-span status, and whether any drifted off their pinned monitors |
| `rdpcraft move [--next\|--prev\|--monitor <id>] [--hwnd <id>] [--match <text>] [--active-only] [--reconnect] [--dry-run] [--json]` | Dynamically move an open fullscreen or windowed `mstsc.exe` session to another physical monitor without disconnecting (re-engaging fullscreen & Dynamic Resolution cleanly; `--reconnect` seamlessly takes over multi-monitor spans) |
| `rdpcraft reanchor [--multi-monitor] [--dry-run] [--json]` | Snap drifted single-monitor RDP windows back (or pass `--multi-monitor` to seamlessly reconnect drifted multi-monitor sessions) |
| `rdpcraft shell-menu status [--json]` | Inspect Win11 top-level MSIX/Sparse and classic `HKCU`/`HKLM` context menu status |
| `rdpcraft shell-menu install [--mode sparse\|classic] [--dev-mode\|--self-sign\|--cert-thumbprint <hex>] [--scope user\|machine] [--dry-run] [--json]` | Register the Win11 top-level or classic `.rdp` context menu |
| `rdpcraft shell-menu uninstall [--mode all\|sparse\|classic] [--scope user\|machine] [--dry-run] [--json]` | Remove selected `.rdp` context menu registrations |
| `rdpcraft policy [--json]` | Show effective Computer (`HKLM`), User (`HKCU`), and local policy values with source provenance and lock status |
| `rdpcraft doctor [--json]` | Run read-only endpoint readiness probes (`mstsc.exe`, `rdpsign.exe`, WebView2 runtime, displays, GPO validity, signing cert store, shell menu) |
| `rdpcraft update [--cached] [--install] [--dry-run] [--json]` | Check GitHub Releases (or GPO `UpdateFeedUrl`) for a newer version; pass `--install` to download the SHA-256 verified `.msi` and launch Windows Installer (`msiexec /qb`); exits `0` up-to-date/installed, `1` update available, `2` error or disabled by GPO |

### Visual Editor Keyboard Shortcuts

- `Ctrl+K` or `/` — Fuzzy search across all standard, hidden, and RemoteApp `.rdp` keys
- `Ctrl+Shift+O` — Open the **Connections** quick-switcher (recent, pinned, and watched `.rdp` files)
- `Ctrl+Shift+S` — Open **Live RDP Sessions** to inspect and move active `mstsc.exe` windows across monitors
- `Ctrl+S` — Save `.rdp` file (with signature-invalidation guardrail)
- `Ctrl+Enter` — Save & launch immediately on pinned monitors
- `Ctrl+D` — Toggle live raw `.rdp` diff preview drawer (highlights `signscope`-covered keys)
- `I` — Flash translucent **Identify Monitors** overlays on all physical displays
- `Esc` — Close open drawers or modals

### Global Tray Watcher Hotkeys (Optional)

- `Ctrl+Alt+Shift+Left` / `Ctrl+Alt+Shift+Right` — Throw the active fullscreen or windowed `mstsc.exe` session to the previous/next physical monitor (enabled while the Tray Watcher is running; toggleable from the Tray menu, Tray Watcher modal, or `rdpcraft tray --hotkeys off`, and automatically disabled when GPO `DisableLiveWindowMove=1` is set)

---

## BYO-Agent Setup & GPO Rollout Prompt (Optional, 100% Local Clipboard)

RdpCraft embeds zero cloud AI SDKs, zero API keys, and makes zero outbound network calls. If you use a local or external coding assistant to plan a personal or Enterprise GPO/BYOC rollout, expand and copy the prompt below:

<details>
  <summary>Copy setup &amp; Enterprise GPO rollout prompt for your own AI assistant (BYO-Agent)</summary>

```text
You are helping me plan and verify a Windows deployment of `RdpCraft` (v0.1.11), a local Rust `.rdp` editor, drift-proof monitor anchor, Win11 context menu, and GPO-managed launcher.

Security & safety rules:
- Never ask for real passwords, internal hostnames, private LAN IPs, usernames, or private signing keys; use RFC 5737 placeholders (`192.0.2.x`, `host-1.example.invalid`) and cert-store thumbprint placeholders (`<SHA256_THUMBPRINT>`).
- Never recommend disabling Windows April 2026 RDP signature warnings via registry hacks (`RedirectionWarningDialogVersion`); use native `rdpsign.exe` signing (`RdpSignCertThumbprint` / `AllowedSigningThumbprints`) instead.
- Do not execute mutating commands (MSI install, registry/GPO writes, `shell-menu install`, or editing `.rdp` files) without showing the exact `--dry-run` / preview plan and waiting for my explicit confirmation.

Exact RdpCraft deployment modes & CLI surface:
- Modes: (1) Full MSIX (`RdpCraft-<ver>-x64.msix`, `Add-AppxPackage` / `Add-AppxProvisionedPackage`), (2) Enterprise WiX MSI (`msiexec /i RdpCraft-<ver>-x64.msi /qn`) + BYOC Sparse MSIX (`rdpcraft shell-menu install --mode sparse --cert-thumbprint <hex>` | `--self-sign` | `--dev-mode` or `packaging/msix/Build-Msix.ps1`), (3) Portable ZIP (`rdpcraft shell-menu install --mode classic --scope user`).
- Core CLI commands: `rdpcraft displays --json`, `rdpcraft inspect <file.rdp> --scrub`, `rdpcraft lint <file.rdp> --json`, `rdpcraft launch <file.rdp> --dry-run --json`, `rdpcraft sync --dry-run --json`, `rdpcraft policy --json`, `rdpcraft doctor --json`, `rdpcraft update --json`, `rdpcraft shell-menu status --json`.
- Exact GPO registry path (`HKLM\Software\Policies\RdpCraft` > `HKCU\Software\Policies\RdpCraft`) and ADMX/ADML value names:
  `RdpSignCertThumbprint` (REG_SZ), `AllowedSigningThumbprints` (REG_MULTI_SZ), `RequireSignedRdp` (REG_DWORD), `DisplayKeysOnly` (REG_DWORD), `EnforcedRdpKeys` (REG_MULTI_SZ), `DefaultTemplatePath` (REG_SZ), `WatchedDirectories` (REG_MULTI_SZ), `TrayAutoStart` (REG_DWORD), `DisableLiveWindowMove` (REG_DWORD), `DisableAiPromptCopy` (REG_DWORD), `AuditEventLogEnabled` (REG_DWORD), `LogLevel` (REG_SZ: `debug`|`info`|`warn`|`error`), `DisableUpdateCheck` (REG_DWORD), `DisableSelfUpdate` (REG_DWORD), `UpdateFeedUrl` (REG_SZ).
- Core `.rdp` keys: `use multimon`, `selectedmonitors`, `winposstr`, `screen mode id`, `desktopwidth`, `desktopheight`, `smart sizing`, `dynamic resolution`, `desktopscalefactor`, `drivestoredirect`, `redirectclipboard`, `keyboardhook`, `enablecredsspsupport`, `remoteapplicationmode`, `remoteapplicationprogram`, `signscope`.

My environment (fill in briefly before sending):
- Target scope: [personal workstation / AD domain GPO / Microsoft Intune / air-gapped]
- Windows versions: [Windows 11 24H2 / Windows 10 22H2]
- Internal PKI / Code Signing cert available? [yes / no / self-sign]
- Needs `.rdp` signing enforcement (`RequireSignedRdp`) or watched-folder tray sync? [yes / no]

Tasks:
1. Recommend the right distribution mode (Full MSIX, WiX MSI + BYOC Sparse MSIX, or Portable ZIP) and explain any trade-offs.
2. Propose exact GPO settings using only the valid ADMX value names above (including `EnforcedRdpKeys` baselines if requested).
3. Provide a safe dry-run & verification checklist using `rdpcraft doctor --json`, `rdpcraft policy --json`, and `rdpcraft lint --json`.
```

</details>

---

## Building from Source (Windows)

Prerequisites: Rust (`>= 1.92`, MSVC toolchain), Windows 10/11 SDK (`makeappx.exe` / `signtool.exe` for MSIX), and WiX Toolset CLI (`dotnet tool install --global wix --version 7.0.0` for MSI).

```powershell
# Build COM shell extension DLL and run tests, Clippy, and strict rustdoc checks
cargo build -p rdpcraft-shell-ext --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps --locked

# Build release binaries
cargo build --workspace --release --locked

# Validate GPO ADMX/ADML templates
.\packaging\gpo\Test-GpoTemplates.ps1

# Build WiX MSI and validate Windows Installer ICEs
.\packaging\wix\Build-Msi.ps1
wix --acceptEula wix7 msi validate .\target\msi\RdpCraft-0.1.11-x64.msi

# Build Full and Sparse MSIX packages
.\packaging\msix\Build-Msix.ps1 -Mode Full
.\packaging\msix\Build-Msix.ps1 -Mode Sparse
```

See [docs/v1-spec.md](docs/v1-spec.md) for the complete architecture, specification, and v2 roadmap.

---

## Security & Supply-Chain Stewardship

- Zero credential storage, zero telemetry, zero third-party CDNs, zero cloud AI SDKs.
- For vulnerability reporting and my long-term stewardship commitments (no silent handoffs, signed commits/tags, CI-only attested releases), see [SECURITY.md — Ownership & Supply-Chain Stewardship](SECURITY.md#ownership--supply-chain-stewardship).

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
