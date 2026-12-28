//! Lossless `.rdp` file parser, serializer, signature inspector, and diff engine.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Character encoding preserved across `.rdp` load and save operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpEncoding {
    /// Standard Windows `mstsc.exe` encoding (UTF-16 LE with BOM `0xFF 0xFE`).
    Utf16LeBom,
    /// UTF-8 with BOM (`0xEF 0xBB 0xBF`).
    Utf8Bom,
    /// Plain UTF-8 without BOM.
    Utf8,
}

/// Line ending style preserved on round-trip serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    CrLf,
    Lf,
}

impl LineEnding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CrLf => "\r\n",
            Self::Lf => "\n",
        }
    }
}

/// Microsoft `.rdp` typed value tag (`:i:`, `:s:`, `:b:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpValueType {
    /// Integer (`:i:`).
    Int,
    /// String (`:s:`).
    Str,
    /// Binary / hex payload (`:b:`).
    Binary,
}

impl RdpValueType {
    pub fn tag(self) -> char {
        match self {
            Self::Int => 'i',
            Self::Str => 's',
            Self::Binary => 'b',
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "i" | "I" => Some(Self::Int),
            "s" | "S" => Some(Self::Str),
            "b" | "B" => Some(Self::Binary),
            _ => None,
        }
    }
}

/// A parsed `key:type:value` entry in an `.rdp` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpEntry {
    pub key: String,
    pub value_type: RdpValueType,
    pub value: String,
}

impl RdpEntry {
    pub fn new(key: impl Into<String>, value_type: RdpValueType, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value_type,
            value: value.into(),
        }
    }

    pub fn format_line(&self) -> String {
        format!("{}:{}:{}", self.key, self.value_type.tag(), self.value)
    }
}

/// Either a valid `.rdp` key/value line or a raw line (blank, comment, or malformed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RdpLine {
    Entry(RdpEntry),
    Raw { text: String },
}

/// Summary of `.rdp` digital signature metadata (`signature:s:` and `signscope:s:`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub has_signature: bool,
    pub has_signscope: bool,
    pub signscope_keys: Vec<String>,
}

impl SignatureInfo {
    /// True when both `signature:s:` and `signscope:s:` are present and non-empty.
    pub fn is_signed(&self) -> bool {
        self.has_signature && self.has_signscope
    }

    /// True if `key` is covered by `signscope:s:` (case-insensitive).
    pub fn covers_key(&self, key: &str) -> bool {
        self.signscope_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key))
    }
}

/// Line-level diff item between two `.rdp` documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpDiffItem {
    pub kind: DiffKind,
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub touches_signscope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Error)]
pub enum RdpParseError {
    #[error("UTF-16 LE input has an odd byte length ({0} bytes after BOM)")]
    OddUtf16Length(usize),
    #[error("invalid UTF-16 sequence in .rdp file: {0}")]
    InvalidUtf16(String),
    #[error("invalid UTF-8 sequence in .rdp file: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

/// Lossless representation of a Microsoft `.rdp` configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpDocument {
    pub encoding: RdpEncoding,
    pub line_ending: LineEnding,
    pub trailing_newline: bool,
    pub lines: Vec<RdpLine>,
}

impl Default for RdpDocument {
    fn default() -> Self {
        Self {
            encoding: RdpEncoding::Utf16LeBom,
            line_ending: LineEnding::CrLf,
            trailing_newline: true,
            lines: Vec::new(),
        }
    }
}

impl RdpDocument {
    /// Parse raw `.rdp` file bytes, auto-detecting UTF-16 LE BOM, UTF-8 BOM, or UTF-8.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, RdpParseError> {
        let (encoding, text) = if bytes.starts_with(&[0xFF, 0xFE]) {
            let payload = &bytes[2..];
            if !payload.len().is_multiple_of(2) {
                return Err(RdpParseError::OddUtf16Length(payload.len()));
            }
            let units: Vec<u16> = payload
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let decoded = String::from_utf16(&units)
                .map_err(|e| RdpParseError::InvalidUtf16(e.to_string()))?;
            (RdpEncoding::Utf16LeBom, decoded)
        } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            let decoded = String::from_utf8(bytes[3..].to_vec())?;
            (RdpEncoding::Utf8Bom, decoded)
        } else {
            let decoded = String::from_utf8(bytes.to_vec())?;
            (RdpEncoding::Utf8, decoded)
        };

        Ok(Self::parse_text(&text, encoding))
    }

    /// Parse decoded `.rdp` text while retaining exact line order and line-ending style.
    pub fn parse_text(text: &str, encoding: RdpEncoding) -> Self {
        let line_ending = if text.contains("\r\n") || !text.contains('\n') {
            LineEnding::CrLf
        } else {
            LineEnding::Lf
        };
        let trailing_newline = text.ends_with('\n');

        let mut lines = Vec::new();
        for raw_line in text.split('\n') {
            let clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            lines.push(parse_line(clean));
        }

        // Removing the synthetic trailing empty segment produced by `split('\n')` when input ends with `\n`.
        if trailing_newline && matches!(lines.last(), Some(RdpLine::Raw { text }) if text.is_empty())
        {
            lines.pop();
        }

        Self {
            encoding,
            line_ending,
            trailing_newline,
            lines,
        }
    }

    /// Serialize back to text preserving original line endings and unknown lines.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let eol = self.line_ending.as_str();
        for (idx, line) in self.lines.iter().enumerate() {
            if idx > 0 {
                out.push_str(eol);
            }
            match line {
                RdpLine::Entry(entry) => out.push_str(&entry.format_line()),
                RdpLine::Raw { text } => out.push_str(text),
            }
        }
        if self.trailing_newline && !self.lines.is_empty() {
            out.push_str(eol);
        }
        out
    }

    /// Serialize back to bytes using the document's preserved encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let text = self.to_text();
        match self.encoding {
            RdpEncoding::Utf16LeBom => {
                let mut out = Vec::with_capacity(2 + text.len() * 2);
                out.extend_from_slice(&[0xFF, 0xFE]);
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out
            }
            RdpEncoding::Utf8Bom => {
                let mut out = Vec::with_capacity(3 + text.len());
                out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
                out.extend_from_slice(text.as_bytes());
                out
            }
            RdpEncoding::Utf8 => text.into_bytes(),
        }
    }

    /// Iterate over all valid parsed entries in file order.
    pub fn entries(&self) -> impl Iterator<Item = &RdpEntry> {
        self.lines.iter().filter_map(|line| match line {
            RdpLine::Entry(e) => Some(e),
            RdpLine::Raw { .. } => None,
        })
    }

    /// Look up the last occurrence of `key` (case-insensitive, matching `mstsc.exe` last-wins semantics).
    pub fn get(&self, key: &str) -> Option<&RdpEntry> {
        self.lines.iter().rev().find_map(|line| match line {
            RdpLine::Entry(e) if e.key.eq_ignore_ascii_case(key) => Some(e),
            _ => None,
        })
    }

    /// Convenience accessor returning the raw string value for `key`.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).map(|e| e.value.as_str())
    }

    /// Convenience accessor parsing an `:i:` integer key.
    pub fn get_int(&self, key: &str) -> Option<i64> {
        self.get(key)
            .filter(|e| e.value_type == RdpValueType::Int)
            .and_then(|e| e.value.trim().parse::<i64>().ok())
    }

    /// Update an existing key in place (preserving position) or insert before signature keys.
    pub fn set(
        &mut self,
        key: impl Into<String>,
        value_type: RdpValueType,
        value: impl Into<String>,
    ) {
        let key = key.into();
        let value = value.into();
        if let Some(RdpLine::Entry(existing)) = self.lines.iter_mut().rev().find(|line| {
            matches!(line, RdpLine::Entry(e) if e.key.eq_ignore_ascii_case(&key))
        }) {
            existing.value_type = value_type;
            existing.value = value;
            return;
        }

        let new_line = RdpLine::Entry(RdpEntry::new(key, value_type, value));
        let sig_pos = self.lines.iter().position(|line| {
            matches!(
                line,
                RdpLine::Entry(e)
                    if e.key.eq_ignore_ascii_case("signscope")
                        || e.key.eq_ignore_ascii_case("signature")
            )
        });
        match sig_pos {
            Some(idx) => self.lines.insert(idx, new_line),
            None => self.lines.push(new_line),
        }
    }

    /// Remove all occurrences of `key` (case-insensitive). Returns true if any were removed.
    pub fn remove(&mut self, key: &str) -> bool {
        let before = self.lines.len();
        self.lines.retain(|line| {
            !matches!(line, RdpLine::Entry(e) if e.key.eq_ignore_ascii_case(key))
        });
        self.lines.len() != before
    }

    /// True if `remoteapplicationmode:i:1` is set.
    pub fn is_remote_app(&self) -> bool {
        self.get_int("remoteapplicationmode") == Some(1)
    }

    /// Extract digital signature and `signscope` metadata.
    pub fn signature_info(&self) -> SignatureInfo {
        let has_signature = self
            .get_str("signature")
            .is_some_and(|v| !v.trim().is_empty());
        let signscope_keys: Vec<String> = self
            .get_str("signscope")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let has_signscope = !signscope_keys.is_empty();

        SignatureInfo {
            has_signature,
            has_signscope,
            signscope_keys,
        }
    }

    /// Compute structured entry-level differences from `self` (original) to `updated`.
    pub fn diff(&self, updated: &Self) -> Vec<RdpDiffItem> {
        let sig = self.signature_info();
        let mut diffs = Vec::new();
        let mut seen = Vec::<String>::new();

        for entry in self.entries() {
            let lower = entry.key.to_ascii_lowercase();
            if seen.contains(&lower) {
                continue;
            }
            seen.push(lower);
            let before_eff = self.get(&entry.key).expect("entry exists");
            match updated.get(&entry.key) {
                Some(after_eff) => {
                    if before_eff.format_line() != after_eff.format_line() {
                        diffs.push(RdpDiffItem {
                            kind: DiffKind::Modified,
                            key: entry.key.clone(),
                            before: Some(before_eff.format_line()),
                            after: Some(after_eff.format_line()),
                            touches_signscope: sig.covers_key(&entry.key),
                        });
                    }
                }
                None => {
                    diffs.push(RdpDiffItem {
                        kind: DiffKind::Removed,
                        key: entry.key.clone(),
                        before: Some(before_eff.format_line()),
                        after: None,
                        touches_signscope: sig.covers_key(&entry.key),
                    });
                }
            }
        }

        for entry in updated.entries() {
            let lower = entry.key.to_ascii_lowercase();
            if seen.contains(&lower) {
                continue;
            }
            seen.push(lower);
            let after_eff = updated.get(&entry.key).expect("entry exists");
            diffs.push(RdpDiffItem {
                kind: DiffKind::Added,
                key: entry.key.clone(),
                before: None,
                after: Some(after_eff.format_line()),
                touches_signscope: sig.covers_key(&entry.key),
            });
        }

        diffs
    }
}

fn parse_line(line: &str) -> RdpLine {
    if line.trim().is_empty() {
        return RdpLine::Raw {
            text: line.to_owned(),
        };
    }

    let mut parts = line.splitn(3, ':');
    if let (Some(key), Some(type_tag), Some(value)) = (parts.next(), parts.next(), parts.next())
        && !key.trim().is_empty()
        && let Some(value_type) = RdpValueType::from_tag(type_tag)
    {
        return RdpLine::Entry(RdpEntry {
            key: key.to_owned(),
            value_type,
            value: value.to_owned(),
        });
    }

    RdpLine::Raw {
        text: line.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_utf16_le_bom_byte_for_byte() {
        let sample = "full address:s:srv01.example.invalid:3389\r\nuse multimon:i:1\r\nselectedmonitors:s:0,1\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in sample.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }

        let doc = RdpDocument::parse_bytes(&bytes).expect("valid utf-16 rdp");
        assert_eq!(doc.encoding, RdpEncoding::Utf16LeBom);
        assert_eq!(doc.line_ending, LineEnding::CrLf);
        assert_eq!(doc.get_str("full address"), Some("srv01.example.invalid:3389"));
        assert_eq!(doc.get_int("USE MULTIMON"), Some(1));
        assert_eq!(doc.to_bytes(), bytes);
    }

    #[test]
    fn inserts_new_keys_before_signature_block_and_detects_signscope_diff() {
        let raw = "full address:s:192.0.2.10\r\nredirectclipboard:i:1\r\nsignscope:s:Full Address,RedirectClipboard\r\nsignature:s:AQABAAAA\r\n";
        let orig = RdpDocument::parse_text(raw, RdpEncoding::Utf8);
        assert!(orig.signature_info().is_signed());
        assert!(orig.signature_info().covers_key("full address"));
        assert!(!orig.signature_info().covers_key("selectedmonitors"));

        let mut edited = orig.clone();
        edited.set("selectedmonitors", RdpValueType::Str, "0,1");
        edited.set("redirectclipboard", RdpValueType::Int, "0");

        let rendered = edited.to_text();
        let sel_pos = rendered.find("selectedmonitors:s:0,1").unwrap();
        let sig_pos = rendered.find("signscope:s:").unwrap();
        assert!(sel_pos < sig_pos);

        let diffs = orig.diff(&edited);
        assert_eq!(diffs.len(), 2);
        let clip_diff = diffs.iter().find(|d| d.key == "redirectclipboard").unwrap();
        assert!(clip_diff.touches_signscope);
        let mon_diff = diffs.iter().find(|d| d.key == "selectedmonitors").unwrap();
        assert!(!mon_diff.touches_signscope);
    }
}
