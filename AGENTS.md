# RdpCraft — Architecture & Developer Map

## Overview

`RdpCraft` is a dual-licensed (`MIT OR Apache-2.0`) Windows-focused Rust workspace for lossless `.rdp` file editing, drift-proof physical monitor pinning (`QueryDisplayConfig` + `EnumDisplayMonitors` ↔ `mstsc /l`), signature inspection & `rdpsign.exe` compliance, Windows 11 top-level shell integration, and zero-backend Enterprise GPO management.

## Crate Layout

| Path | Role | Platform |
|---|---|---|
| `crates/rdpcraft-core` | Pure-Rust `.rdp` lossless UTF-16/UTF-8 parser & serializer, typed `.rdp` key catalog (including client-side RemoteApp), `.rdp` linter, `signscope` inspector, privacy redactor, EDID/spatial monitor matcher, contiguity validator, `winposstr` math, GPO/user/sidecar precedence merger | Platform-independent (100% unit-testable) |
| `crates/rdpcraft-win` | Win32 bindings via `windows` crate: `QueryDisplayConfig` (CCD) + `EnumDisplayMonitors` mapped to `mstsc /l` indices, `HKLM`/`HKCU` GPO policy registry reader, Cert Store + WebView2 doctor probes, tray/window management (Slice 4) | Windows (`x86_64-pc-windows-msvc`) |
| `crates/rdpcraft` | Main `rdpcraft.exe` binary (`1.9 MB` release): `clap` CLI (`displays`, `inspect`, `lint`, `launch`, `edit`, `new`, `sign`, `sync`, `tray`, `sessions`, `reanchor`, `shell-menu`, `policy`, `doctor`), on-demand `wry` WebView2 offline editor (`crates/rdpcraft/ui/*`), and pure-Win32 tray watcher | Windows |
| `crates/rdpcraft-shim` | Tiny console-subsystem `rdpcraft.com` shim paired with GUI-subsystem `rdpcraft.exe` so PowerShell/CMD/agent stdout piping works without flashing a console box on GUI/Explorer launches | Windows |
| `crates/rdpcraft-shell-ext` | Native `cdylib` COM DLL (`rdpcraft_shell_ext.dll`) implementing `IExplorerCommand` + `IEnumExplorerCommand` for Windows 11 top-level `.rdp` cascading context menu (`RdpCraft ▸`) | Windows |
| `packaging/gpo` | Self-contained Enterprise GPO `RdpCraft.admx` + `en-US/RdpCraft.adml` (Computer `HKLM` & User `HKCU`, all 12 v1 policies) + `Test-GpoTemplates.ps1` validator | Windows / Intune |
| `packaging/wix` | WiX v5/v6/v7 `.wxs` + `Build-Msi.ps1` for silent AD GPO `.msi` installation (`msiexec /qn`), classic `HKLM` `.rdp` cascading menu, and system `PATH` | Windows |
| `packaging/msix` & `packaging/assets` | Shared `AppxManifest.template.xml`, `Build-Msix.ps1` (Full & Sparse `.msix` with auto-templated cert `Publisher`), and generated `RdpCraft` brand PNG/ICO icons (embedded into `rdpcraft-win`) | Windows |

## Key Invariants

- **Zero credential storage, zero telemetry, zero third-party CDNs, zero cloud AI SDKs.**
- **Lossless `.rdp` round-tripping:** preserve unknown keys, ordering, and encoding (UTF-16 LE BOM vs UTF-8). Never inject custom non-Microsoft keys into `.rdp` files.
- **Policy precedence:** `HKLM\Software\Policies\RdpCraft` → `HKCU\Software\Policies\RdpCraft` → `%APPDATA%\RdpCraft\` → adjacent `<file>.rdp.toml` sidecar → raw `.rdp` defaults.
- **Spec:** See [docs/v1-spec.md](docs/v1-spec.md) for the full approved v1 design and verification slices.

## Build & Verify

```powershell
cargo build -p rdpcraft-shell-ext --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps
```
