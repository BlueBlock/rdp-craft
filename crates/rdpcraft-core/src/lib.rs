//! Pure-Rust core domain library for `RdpCraft`.
//!
//! Contains zero OS-specific dependencies so `.rdp` parsing, monitor matching,
//! contiguity geometry, linting, privacy redaction, and GPO precedence can be
//! verified deterministically across platforms.

pub mod display;
pub mod lint;
pub mod policy;
pub mod rdp;
pub mod redact;
pub mod schema;
pub mod update;
