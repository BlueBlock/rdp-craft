# RdpCraft

**Windows `.rdp` file editor, drift-proof monitor anchor, Win11 top-level context menu, and zero-backend Enterprise GPO launcher** — built in Rust.

> **Status:** Active v1 development (Slices 1–4 complete: Core, Win32 Display Engine, CLI, Win11 Top-Level Context Menu, Offline WebView2 Visual Editor, and Pure-Win32 Tray Watcher). See [docs/v1-spec.md](docs/v1-spec.md).

## Highlights

- **Lossless `.rdp` engine:** Reads and writes UTF-16 LE BOM and UTF-8 `.rdp` files while preserving unknown keys, ordering, and `signature:s:` / `signscope:s:` integrity.
- **Drift-proof monitor pinning:** Identifies physical monitors via Win32 `QueryDisplayConfig` (CCD / EDID / `monitorDevicePath`) + `EnumDisplayMonitors`, validates Windows' edge-contiguity rule, and resolves live `mstsc /l` indices at launch time.
- **First-class CLI (`--json` & `--dry-run`):** `rdpcraft displays`, `inspect`, `lint`, `policy`, and `doctor` work cleanly in PowerShell, Intune Proactive Remediations, and agent workflows via `rdpcraft.com` + `rdpcraft.exe`.
- **Enterprise & GPO ready (zero admin backend):** `HKLM` / `HKCU` Group Policy precedence, cert-rotation-safe `rdpsign.exe` verification, and deterministic exit codes (`0` clean, `1` warning/drift, `2` error).
- **Privacy & stewardship:** 100% local, zero telemetry, zero credential storage (Windows Credential Manager stays authoritative), zero third-party CDNs. See [SECURITY.md — Ownership & Supply-Chain Stewardship](SECURITY.md#ownership--supply-chain-stewardship).

## Quick CLI Usage (Slices 1–2)

```powershell
# Inspect live physical displays, EDID/device paths, DPI, and predicted mstsc /l IDs
rdpcraft displays
rdpcraft displays --json

# Inspect parsed keys, RemoteApp status, and signature/signscope state of an .rdp file
rdpcraft inspect .\server.rdp --json

# Lint an .rdp file against live displays and active GPO policies
rdpcraft lint .\server.rdp --json

# Register Windows 11 top-level cascading context menu on .rdp files
rdpcraft shell-menu install --mode sparse --dev-mode          # Developer Mode (no cert)
rdpcraft shell-menu install --mode sparse --self-sign         # Personal local self-signed cert
rdpcraft shell-menu install --mode sparse --cert-thumbprint <THUMBPRINT> # Enterprise PKI / ADCS
rdpcraft shell-menu install --mode classic --scope user       # Zero-admin HKCU fallback
rdpcraft shell-menu status --json

# Inspect effective HKLM / HKCU GPO policies and run endpoint health checks
rdpcraft policy --json
rdpcraft doctor --json
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
