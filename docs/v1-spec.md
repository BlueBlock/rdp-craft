# RdpCraft — V1 Specification

> **Status:** Complete — V1 (Slices 1–5 implemented and verified; ready for `v0.1.0`)
> **Repository:** `C:\source\rdp-craft` (`BlueBlock/rdp-craft`)
> **License:** Dual `MIT OR Apache-2.0` (`LICENSE-MIT` + `LICENSE-APACHE`)
> **Stack:** Rust workspace (`rdpcraft.exe`, `rdpcraft.com` console shim, `rdpcraft-shell-ext.dll`) + on-demand native Windows `WebView2` (`wry`, 100% bundled offline, zero CDNs)

---

## 1. Goals & Non-Goals

### Goals
- **Impressive, tech-user-efficient `.rdp` editor & creator:** exposures for standard, hidden, and client-side RemoteApp `.rdp` keys (`selectedmonitors`, `winposstr`, `remoteapplication*`, gateway, friendly drive-letter redirection picker, display/DPI, session options) with lossless UTF-16 LE BOM / UTF-8 round-tripping, **New / Clone from `Default.rdp`** authoring, an **Identify Monitors** screen flash, and a **live raw `.rdp` diff preview** before saving.
- **Smooth everywhere (including GPU-less RDP sessions):** on-demand native Windows `WebView2` (`wry`) UI bundled 100% offline inside `rdpcraft.exe` — crisp `Segoe UI Variable` typography, automatic Windows Dark/Light + Mica titlebar, and zero GPU-renderer lag over software RDP. Zero WebView2 process runs during CLI, `--launch`, or `--tray`.
- **Drift-proof monitor pinning:** bind `.rdp` files to **stable physical monitor identities** (EDID / `monitorDevicePath`) + portable fallback spatial rules, resolving live `mstsc.exe` monitor IDs right before launch and on display/wake events.
- **First-class CLI & agent-friendly automation:** deterministic subcommands with `--json`, `--dry-run`, and standard exit codes (`0`/`1`/`2`), paired with a tiny `rdpcraft.com` console shim so PowerShell/CMD piping works cleanly without flashing a console box in GUI/Explorer/tray launches.
- **Signature status & `.rdp` linting (v1):** show Signed / Unsigned / Will-Invalidate status + `signscope` preview, and catch silent `mstsc` misconfigurations before launch.
- **Top-level Windows 11 File Explorer cascading context menu (`RdpCraft ▸`)** scoped strictly to `.rdp` files via native `IExplorerCommand` + `IEnumExplorerCommand`.
- **Lightweight optional system-tray watcher** that survives DisplayPort wake / sleep / dock monitor shuffles cleanly.
- **Enterprise & GPO ready (zero custom admin backend):** WiX `.msi` (classic AD GPO Software Installation + silent `msiexec /qn`), full & sparse `.msix` (Microsoft Store / SignPath / Enterprise ADCS BYOC), `HKLM` + `HKCU` GPO `.admx`/`.adml` templates, cert-rotation-safe `rdpsign.exe` support (April 2026 KB5083769 / KB5082200), optional Windows Application Event Log audit events, and `rdpcraft doctor --json` for Intune Proactive Remediations.
- **Privacy & supply-chain hygiene:** 100% local, zero telemetry/phone-home, zero auto-update checks, zero cloud AI SDKs/keys, zero credential storage (Windows Credential Manager stays authoritative), zero third-party CDNs.

### Non-Goals
- Multi-protocol / VNC / SSH management (see Section 8).
- Server-side RemoteApp host publishing (`TSAppAllowList` / `RDP2MSI` — see Section 8).
- Custom central admin web backend / server database (see Section 8).
- Replacing `mstsc.exe` with an embedded ActiveX or custom RDP client, or storing user passwords.
- DLL injection into `mstsc.exe` or registry hacks bypassing Windows RDP security warnings.

---

## 2. Workspace Architecture (Rust)

Single Cargo workspace producing compact native Windows binaries with zero external runtime prerequisites (relying only on OS-native `mstsc.exe`, optional `rdpsign.exe`, and OS-preinstalled Edge WebView2 for the on-demand editor):

```mermaid
flowchart LR
    EXP["Win11 Explorer (.rdp right-click)"] --> DLL["rdpcraft-shell-ext.dll<br/>IExplorerCommand + IEnumExplorerCommand"]
    PS["PowerShell / Intune / Agents"] --> SHIM["rdpcraft.com (console shim)"]
    DLL -- "spawns detached" --> EXE["rdpcraft.exe (GUI subsystem)"]
    SHIM -- "attaches stdout/exit" --> EXE
    EXE --> UI["On-demand WebView2 (wry)<br/>100% offline bundled HTML/CSS/SVG/JS"]
    EXE --> CORE["rdpcraft-core (pure Rust)<br/>.rdp parser · schema · linter · redactor<br/>EDID matching · contiguity · precedence"]
    EXE --> WIN["rdpcraft-win (windows-rs)<br/>QueryDisplayConfig · EnumDisplayMonitors<br/>Tray/WM_DISPLAYCHANGE · GPO · EventLog"]
    WIN --> MSTSC["mstsc.exe & optional rdpsign.exe"]
```

| Crate / Artifact | Type | Responsibility |
|---|---|---|
| `rdpcraft-core` | Pure Rust `lib` | Lossless `.rdp` parser/serializer (UTF-16 LE BOM & UTF-8; preserves unknown keys, key order, and signature blocks); typed `.rdp` key catalog (incl. client-side RemoteApp keys); `.rdp` linter & `signscope` inspector; deterministic privacy redactor + scrubbed report builder; EDID/spatial monitor matcher; contiguity validator; remote-primary ordering; `winposstr` math; policy/config precedence merger. |
| `rdpcraft-win` | Windows `lib` (`windows` crate) | `QueryDisplayConfig` (CCD) + `EnumDisplayMonitors` correlated to exact `mstsc /l` index ordering; `Identify Monitors` translucent screen flash windows; `TscShellContainerClass` window matching & snap-back (excluding `RAIL_WINDOW`); `WM_DISPLAYCHANGE`/`WM_POWERBROADCAST` debounced listener; `HKLM` & `HKCU` GPO policy reader; Windows Cert Store lookup; optional Windows Application Event Log writer; `mstsc.exe` / `rdpsign.exe` runner. |
| `rdpcraft-shell-ext` | Native `cdylib` COM DLL | Implements `IExplorerCommand` + `IEnumExplorerCommand` scoped strictly to `.rdp`. Zero disk/network I/O on menu open; `Invoke` immediately spawns detached `rdpcraft.exe`. |
| `rdpcraft` (`rdpcraft.exe`) | Native GUI `.exe` | Subcommand dispatcher (`clap`), on-demand `wry` WebView2 host (`include_str!`-bundled offline UI, zero CDNs), headless `<50 ms` launch/sign/sync/lint/inspect/doctor/policy runner, and pure-Win32 `--tray` resident (~2–4 MB idle RAM, zero idle WebView2/GPU). |
| `rdpcraft-shim` (`rdpcraft.com`) | Tiny console `.com` | Minimal console wrapper paired with `rdpcraft.exe` so terminal/PowerShell/agent invocations (`rdpcraft displays --json \| ConvertFrom-Json`) get native stdout/stderr piping and exit codes while GUI/Explorer/tray launches never flash a console window. |

---

## 3. UX Craft, Efficiency & Scoped AI-Friendliness

### Visual & Keyboard-First UX Standard (Editor UI)
- **Native Windows 11 polish:** `Segoe UI Variable` typography, automatic Windows Dark/Light theme sync + Mica titlebar, high-contrast WCAG AA (`>= 4.5:1`) tokens, zero third-party CDNs, smooth software rendering over GPU-less RDP sessions.
- **Proportional live monitor canvas front-and-center:** draws actual relative display sizes/offsets, friendly model names, resolution & DPI badges, click-to-toggle selection, click/star to set remote primary (first ID in `selectedmonitors`), live glowing shared-edge contiguity indicator, and 1-click **Identify** screen flash.
- **Keyboard-first efficiency:**
  - `Ctrl+K` / `/` — instant fuzzy search across all standard, hidden, and RemoteApp `.rdp` keys
  - `Ctrl+S` — save (with signature-impact guardrail)
  - `Ctrl+Enter` — save & launch on pinned monitors
  - `Ctrl+D` — toggle live syntax-colored **Raw `.rdp` Diff Preview** drawer (highlights `signscope`-covered lines)
  - `I` — flash **Identify Monitors** overlay; `Esc` — dismiss modals/drawers
- **Calm status strip:** Signature badge · Lint count · RemoteApp/Desktop badge · Effective GPO lock badge (opens read-only Effective Policy view when policy-managed). No auto-opening first-visit tour popups (optional quiet footer **Quick Guide** modal only on click).

### First-Class CLI Surface
All inspection/diagnostic/sync commands support `--json`, deterministic exit codes (`0` clean/ok, `1` warning/drift, `2` error/invalid), and `--dry-run` where mutating:
- `rdpcraft displays [--json]` — live CCD/EDID identities, bounds, DPI, and exact `mstsc /l` indices
- `rdpcraft inspect <file.rdp> [--json] [--scrub] [--ai-prompt]` — parsed keys, RemoteApp mode, effective monitor binding, signature/`signscope` status, and scrubbed report/AI prompt
- `rdpcraft lint <file.rdp> [--json] [--offline]` — linter & contiguity checks
- `rdpcraft launch <file.rdp> [--dry-run] [--json]` — resolve pinned monitors → launch `mstsc.exe`
- `rdpcraft edit <file.rdp>` / `rdpcraft new [path]` — open WebView2 editor (supports seeding from `Default.rdp` or corporate `DefaultTemplatePath`)
- `rdpcraft sign <file.rdp> [--thumbprint <sha256>] [--dry-run]` — sign/re-sign via `rdpsign.exe`
- `rdpcraft sync [--dir <path>] [--include-bound] [--dry-run] [--json]` — headless watched-folder `.rdp` sync
- `rdpcraft tray [--debounce-ms <ms>]` — run pure-Win32 tray watcher
- `rdpcraft sessions [--json]` — inspect active `mstsc.exe` (`TscShellContainerClass`) windows and drift status
- `rdpcraft reanchor [--multi-monitor] [--dry-run] [--json]` — snap drifted single-monitor RDP windows back or seamlessly reconnect multi-monitor sessions
- `rdpcraft shell-menu <install|uninstall|status> [--mode sparse|classic] [--cert-thumbprint ...|--self-sign|--dev-mode]`
- `rdpcraft policy [--json]` — show effective `HKLM`/`HKCU` GPO policies and source precedence
- `rdpcraft doctor [--json]` — Intune/helpdesk health probe (shell-ext registration, WebView2 runtime, cert store check, GPO validity)

### Scoped, Scrubbed "Copy AI Prompt" (BYO-Agent / Zero Cloud AI)
- **Zero cloud AI / zero keys / zero outbound calls** — 100% local clipboard prompt builder.
- **2 quiet touchpoints only** (intentionally omitted from topbar, monitor canvas, Win11 context menu, and tray):
  1. **Editor → Lint & Signature Drawer** (next to `Copy Scrubbed Report`): subtle `.btn-accent` **`Copy AI Prompt`** button (hidden if GPO `DisableAiPromptCopy=1`; disabled if preview textarea is empty; wraps the live editable scrubbed preview so manual edits are preserved).
  2. **`README.md` → Collapsible `<details>` setup prompt** for personal or Enterprise GPO/BYOC configuration.
- **Strict scrubbing (`rdpcraft-core`) & prompt-injection defense:**
  - Redacts before copying: `full address`, `alternate full address`, `gatewayhostname`, `kdcproxyname`, `loadbalanceinfo`, `rdgiskdcproxy` (→ RFC 5737 placeholders `host-1.example.invalid` / `192.0.2.10`), `username`/`domain`/`pcb`/`password 51`, raw `signature:s:` base64 blob (keeping only summary + `signscope` key list), cert thumbprints, EDID serials/`monitorDevicePath`, and `C:\Users\<user>\` local paths.
  - Fences payload inside `<scrubbed_rdp_report>...</scrubbed_rdp_report>`, neutralizes delimiter breakouts (`</scrubbed_rdp_report>` → `[/scrubbed_rdp_report]`), states an explicit untrusted-data preamble, and includes exact valid `.rdp` schema keys & safety invariants (never advise disabling April 2026 RDP warnings via registry hacks).

---

## 4. Windows 11 Top-Level Context Menu (`RdpCraft ▸`)

Single clean top-level cascading entry on `.rdp` files with the `RdpCraft` icon:
1. **Launch on Pinned Monitors** — headless `<50 ms` live monitor resolution → `mstsc.exe`
2. **Edit in RdpCraft…** — opens WebView2 editor (monitor canvas, `.rdp` key editor, diff preview, signature status, and linter)
3. **Sign / Re-sign `.rdp` File** *(conditional — shown only when a signing cert thumbprint is configured via user settings or GPO)*

---

## 5. Monitor Pinning, Binding Storage, Linting & Sleep/Dock Behavior

### Hybrid Binding Storage & Precedence
Keep `.rdp` files 100% vanilla Microsoft format (zero custom keys injected into `.rdp` files):
1. **Default writable store:** `%APPDATA%\RdpCraft\bindings.toml` — keyed by canonical `.rdp` path with fallback match on `full address` + filename (survives file moves/renames, keeps Desktop/OneDrive clean, works on read-only Enterprise shares, stores per-machine EDID/`monitorDevicePath` pins).
2. **Optional portable sidecar:** Adjacent `<file>.rdp.toml` honored **read-only** as a fallback seed (plus an opt-in **"Export portable sidecar"** action in the editor) for sharing portable *spatial* rules (e.g., *"all external monitors"*, *"leftmost 2"*) across OneDrive or Enterprise shares.
3. **Deterministic precedence:** `Computer GPO (HKLM)` → `User GPO (HKCU)` → `Local %APPDATA% binding/config` → `Adjacent .rdp.toml sidecar` → `Raw .rdp defaults`.

### Pre-Launch Validation, Signature Status & Basic `.rdp` Linter (V1)
- **Monitor validation:** verify selected monitors are **physically contiguous** (share a screen edge) so `mstsc.exe` never silently collapses to 1 display; place the designated remote primary monitor **first** in `selectedmonitors:s:`.
- **Signature status & April 2026 protection (KB5083769 / KB5082200):**
  - Display clear status badge (**Signed** / **Unsigned** / **Signature Will Invalidate on Save**) and list `signscope:s:`-covered keys.
  - Validate existing signatures against `AllowedSigningThumbprints` (when configured) to support smooth corporate cert rotation.
  - When `RdpSignCertThumbprint` is configured (user or GPO), re-sign cleanly via `rdpsign.exe /sha256 <thumbprint>`.
  - Without a configured cert, **never silently corrupt a valid signature** — warn explicitly in the editor, and skip mutating signed files during tray/headless sync (or launch via a temporary copy only if permitted by policy).
- **Basic `.rdp` linter (`rdpcraft-core`, shown in editor & `rdpcraft lint [--json]`):**
  - `selectedmonitors` set while `use multimon:i:1` is missing/disabled
  - Non-contiguous monitor selection
  - Mixed-DPI / mismatched-resolution advisory when selected monitors differ in scaling or vertical alignment
  - Off-screen `winposstr` coordinates relative to the current virtual desktop
  - Overly broad local redirection warning (`drivestoredirect:s:*`, paired with friendly per-drive-letter checkboxes in the editor)
  - RemoteApp checks: show **"RemoteApp Mode"** badge when `remoteapplicationmode:i:1`, warn if `remoteapplicationprogram` is missing/empty, and annotate desktop-only keys ignored by `mstsc.exe` in RemoteApp mode (`winposstr`, `desktopwidth`/`desktopheight`, `screen mode id`) while preserving `selectedmonitors` monitor-scope resolution
  - Policy compliance checks (`EnforcedRdpKeys` violations) & malformed/duplicate `.rdp` key entries

### Always-Running Tray Watcher (Sleep / Wake / Dock)
- Listens to `WM_DISPLAYCHANGE` and `WM_POWERBROADCAST` with a configurable settle debounce (default `2000 ms`) so DisplayPort monitors finish EDID negotiation first.
- **Windowed & single-monitor fullscreen `mstsc.exe`:** detects tracked `TscShellContainerClass` windows that drifted onto the wrong physical monitor and snaps them back cleanly via `SetWindowPlacement` / `SetWindowPos`. Explicitly ignores seamless RemoteApp windows (`RAIL_WINDOW`).
- **Multi-monitor fullscreen (`use multimon:i:1` + `selectedmonitors`):**
  1. Automatically refreshes `selectedmonitors:s:` / `winposstr:s:` on watched `.rdp` files whenever display topology settles (respecting signed-file & GPO policies), so normal double-clicking always launches cleanly.
  2. Provides a 1-click **"Re-anchor Session"** tray action/hotkey that re-launches `mstsc.exe` with the updated `.rdp` file to seamlessly take over the active remote session on the right monitors without closing remote apps.

---

## 6. Enterprise, GPO & Multi-Mode Distribution (Zero Admin Backend)

All three distribution modes ship **the exact same Rust binaries** and build with 100% open-source / Windows SDK tooling (Rust + WiX Toolset + `MakeAppx`/`SignTool` — no paid Enterprise installer suite, no custom server backend):

| Mode | Format / Packaging | Audience | Win11 Top-Level Menu |
|---|---|---|---|
| **1. Public Signed MSIX** | Full `.msix` (Microsoft Store and/or SignPath-signed GitHub Release) | General Win11 users & Intune/SCCM | Native out of the box (supports machine-wide `Add-AppxProvisionedPackage`) |
| **2. Enterprise / Personal BYOC** | WiX `.msi` (`msiexec /qn` silent install) + `AppxManifest.xml` template & `rdpcraft shell-menu` (`--cert-thumbprint`, `--self-sign`, `--dev-mode`) | Classic AD GPO Software Installation, Store-blocked Enterprise PKI (ADCS), & personal use | Supported via internal-CA or local self-signed sparse/full `.msix` (`Publisher` auto-templated from cert Subject); classic `HKLM` menu always registered as baseline |
| **3. Portable ZIP** | Standalone `rdpcraft.exe` + `rdpcraft.com` | No-admin / locked-down endpoints | Zero-admin `HKCU` classic menu fallback (*Show more options* on Win11; top-level on Win10) |

### Group Policy Administrative Templates (`RdpCraft.admx` / `RdpCraft.adml`)
- Registry paths: **`HKLM\Software\Policies\RdpCraft\`** (Computer) > **`HKCU\Software\Policies\RdpCraft\`** (User) — read-only override above user settings; inspectable via `rdpcraft policy --json` and the UI Effective Policy view.
- **V1 Policies:**
  - `RdpSignCertThumbprint` (`REG_SZ`): corporate Code Signing SHA-256 thumbprint for `rdpsign.exe`
  - `AllowedSigningThumbprints` (`REG_MULTI_SZ`): accepted SHA-256 thumbprints for seamless corporate cert rotation
  - `RequireSignedRdp` (`REG_DWORD`): block modifying/stripping signatures without valid re-signing
  - `DisplayKeysOnly` (`REG_DWORD`): lock editor/sync to display & monitor keys only (forbids editing host/gateway/redirection keys)
  - `EnforcedRdpKeys` (`REG_MULTI_SZ`): mandatory `.rdp` key baselines enforced on save/launch (e.g., `enablecredsspsupport:i:1`)
  - `DefaultTemplatePath` (`REG_SZ`): corporate read-only `.rdp` template (e.g., `NETLOGON`/DFS) used by **New `.rdp`**
  - `WatchedDirectories` (`REG_MULTI_SZ`): centrally managed folders for tray auto-sync
  - `TrayAutoStart` / `DisableLiveWindowMove` (`REG_DWORD`): operational controls
  - `DisableAiPromptCopy` (`REG_DWORD`): hides the local clipboard `Copy AI Prompt` button in high-security / air-gapped orgs
  - `AuditEventLogEnabled` (`REG_DWORD`) & `LogLevel` (`REG_SZ`): optional zero-secret operational events written to the Windows Application Event Log (collected natively by WEF/EDR/SIEM) and/or `%LOCALAPPDATA%\RdpCraft\logs\`

---

## 7. Phased V1 Implementation Slices (Verification-First)

- [x] **Slice 1 — Core, Win32 Display Engine & CLI POC (`35bc909`):** `rdpcraft-core` + `rdpcraft-win` + `rdpcraft.exe` + `rdpcraft.com` shim implementing `displays`, `inspect`, `lint`, `policy`, and `doctor` (all with `--json`), verified directly against live `mstsc /l` output on this machine plus comprehensive unit tests (UTF-16/UTF-8 round-trip, contiguity, EDID matching, linter, redactor/breakout, policy precedence).
- [x] **Slice 2 — Win11 Top-Level Context Menu POC (`90ad2df`):** `rdpcraft_shell_ext.dll` (`IExplorerCommand` + `IEnumExplorerCommand`) + `AppxManifest.xml` + `rdpcraft shell-menu` BYOC/self-sign/DevMode registration verified live on `.rdp` files in Windows 11 Explorer and via COM ABI smoke tests.
- [x] **Slice 3 — Polished Offline WebView2 Editor & `launch`/`sign` (`d0afb3e`):** On-demand `wry` WebView2 UI (bundled 100% offline, zero CDNs, `Segoe UI Variable`, Dark/Light + Mica, proportional SVG monitor canvas, **Identify Monitors** flash, **New/Clone**, drive-letter picker, RemoteApp section, live raw `.rdp` diff preview, signature status, optional `rdpsign.exe`, scoped scrubbed `Copy AI Prompt`) + automated Playwright Web UI verification (14/14 checks: clipboard redaction, delimiter breakout, WCAG AA contrast in Dark & Light modes, offline HTML screenshot gallery).
- [x] **Slice 4 — Tray Watcher & Re-Anchor (`b76206b`):** Pure-Win32 tray resident (`WM_DISPLAYCHANGE` + wake debounce) + watched-folder auto-sync + live single-monitor snap-back (`RAIL_WINDOW`-safe) + 1-click multi-monitor re-anchor + `sessions`/`reanchor` CLI + optional Windows Application Event Log & local JSONL audit events.
- [x] **Slice 5 — Packaging, GPO ADMX & CI:** WiX `.msi` (`packaging/wix/RdpCraft.wxs` + `Build-Msi.ps1`, silent `msiexec /qn`, ICE-validated), Full & Sparse `.msix` packaging script (`packaging/msix/Build-Msix.ps1`, strict `makeappx.exe` + `signtool.exe`), self-contained `HKLM`+`HKCU` `RdpCraft.admx`/`.adml` (`packaging/gpo/` + validator), GitHub Actions CI + CodeQL Rust + `zizmor` + tag-gated Release workflow with `SHA256SUMS` & SLSA build provenance attestations, full `README.md` with collapsible BYO-Agent setup prompt, and final `v0.1.0` readiness.

---

## 8. V2 Roadmap & Deferred / Won't Do Decisions

### Planned V2 Roadmap (clean seams preserved in v1)
- Full-screen ad-hoc **"Click physical monitors + Enter"** quick-pick launcher mode
- Reusable `.rdp` templates / presets & folder bulk-apply
- Named hardware-triggered display profiles (*Home Dock* / *Office* / *Laptop*)
- Folder batch bulk-edit & batch `.rdp` re-signing / signature audit table
- Scriptable CLI `rdpcraft get / set` key mutation subcommands
- Global hotkey fuzzy quick-launcher over existing `.rdp` folders & *"focus existing session instead of spawning duplicate"*
- Multi-host window grid / tiling presets
- Pre-flight DNS / TCP / UDP / RD Gateway / TLS connection diagnostics & Windows Credential Manager status badge (*Forget saved credential*, never storing passwords)

### Deferred / Won't Do

| Item | Status | Why | Chosen Alternative | Revisit Trigger |
|---|---|---|---|---|
| VNC / SSH / multi-protocol support | **Won't Do** | No standard Windows client or file format; pulls scope into competing with `1Remote` | Keep `RdpCraft` laser-focused on native Windows RDP (`mstsc.exe` / `rdpsign.exe` / GPO) | Never (separate product if ever desired) |
| Server-side RemoteApp publishing (`TSAppAllowList` / `RDP2MSI`) | **Won't Do** | Requires Admin UAC on host servers, mutates Terminal Server registry, and relies on unsupported workarounds on non-Server Windows | Support **client-side** RemoteApp `.rdp` editing, linting, signing, and `selectedmonitors` resolution; pair with RDS / `remoteapptool` on the host | Never (different security boundary) |
| Custom Enterprise Admin Server / Web Console | **Won't Do** | Adds server hosting, patching, RBAC, and InfoSec burden that large orgs actively avoid for desktop tools | Stateless client managed natively via AD GPO (`.msi` + `.admx`), Intune/SCCM (`.msix` + `doctor --json`), ADCS PKI, and Windows Event Log / SIEM | Never |
| Built-in password vault / ActiveX / IronRDP client | **Won't Do** | High credential-storage risk; loses native `mstsc.exe` DPI/codec parity | Native `mstsc.exe` + Windows Credential Manager | Only if Microsoft removes `mstsc.exe` |
| Injecting DLLs into `mstsc.exe` to mutate live multi-monitor spans | **Won't Do** | Brittle across Windows updates; triggers Enterprise EDR/AV | Auto-sync `.rdp` on display settle + 1-click seamless reconnect | Only if Microsoft adds a supported runtime monitor-rebind API |
| Registry hack disabling April 2026 RDP warnings | **Won't Do** | Weakens security posture; conflicts with Enterprise policies | Native optional `rdpsign.exe` integration + `AllowedSigningThumbprints` | None |
| Linux / macOS binaries | **Deferred** | Core workflows (`mstsc.exe`, Win32 CCD, Win11 shell, GPO) are Windows-only | Keep `rdpcraft-core` OS-independent Rust | Community request for cross-platform `.rdp` linting CLI |

---

## 9. V1 Completion Status

All five v1 implementation and verification slices are complete and verified locally (`cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, GPO ADMX/ADML validation, WiX `.msi` build + ICE validation, and Full + Sparse `.msix` `makeappx.exe` packaging). Ready to publish `BlueBlock/rdp-craft` and cut `v0.1.0`.
