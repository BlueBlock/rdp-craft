# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in RdpCraft, please report it privately via GitHub Security Advisories on `BlueBlock/rdp-craft` rather than opening a public issue. Please include reproduction steps, affected versions, and any relevant scrubbed `.rdp` or policy samples (never include real credentials, private keys, or internal hostnames/IPs).

## Security Design Invariants

- **Zero credential storage:** RdpCraft never stores, encrypts, or intercepts RDP passwords. All authentication stays inside Windows `mstsc.exe` and Windows Credential Manager.
- **Zero telemetry / opt-in verified updates:** RdpCraft collects zero analytics, zero crash reports, zero machine identifiers, and embeds zero cloud AI SDKs. The visual editor performs a passive, anonymous, 24-hour cached version check against GitHub Releases (or an Enterprise-configured `UpdateFeedUrl`) only when opened interactively—never during headless CLI, `launch`, `sync`, or `tray`—and never downloads or runs installers in the background. When a user explicitly clicks **Install Update** or runs `rdpcraft update --install`, RdpCraft downloads the `.msi` over HTTPS via native WinHTTP, enforces a strict native Windows CNG SHA-256 checksum match against `SHA256SUMS` (or the Enterprise manifest `msi_sha256`), and launches `msiexec.exe` under standard Windows UAC. Air-gapped and GPO-managed environments can disable update checks (`DisableUpdateCheck=1`) or block installer downloads while keeping notifications (`DisableSelfUpdate=1`) via `HKLM`/`HKCU` GPO or `config.toml`.
- **Signature preservation:** RdpCraft inspects `signature:s:` and `signscope:s:` before writing `.rdp` files and never silently strips or corrupts valid signatures without explicit user action or configured `rdpsign.exe` re-signing.
- **Privacy scrubbing:** Any diagnostic export or clipboard prompt built by RdpCraft redacts hostnames, LAN IPs, usernames, domains, legacy `password 51` blobs, raw signatures, cert thumbprints, monitor serials/device paths, and local user paths.

## Ownership & Supply-Chain Stewardship

- **Not for sale / no silent handoffs:** I will never quietly sell, monetize, or transfer ownership of this repository, its release pipelines, or any downstream package manifests (such as MSI/MSIX/WinGet/Store entries).
- **Public advance notice:** I will announce publicly in a pinned GitHub issue and release notes *before* adding another maintainer with commit/release access or transferring ownership.
- **Archive cleanly over unvetted handover:** If I ever step away without a vetted, publicly announced successor, I will archive this repository cleanly so users and enterprises can inspect and fork it openly rather than handing control to an unknown third party.
- **Verifiable releases & signed provenance:** Official release artifacts are built exclusively in CI with SHA-256 checksums and build provenance attestations (never uploaded manually), and new commits and release tags are cryptographically SSH-signed (`Verified` on GitHub).
