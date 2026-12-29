//! Direct Snapper config and `info.xml` parsing plus discovery.
//!
//! Everything here is read-only and works without the Snapper daemon or CLI.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::model::{LiveRoot, Snapshot};

use super::{SnapperDiscovery, SnapperError, SubvolumeResolver};

/// Default Snapper configuration directory.
pub const DEFAULT_SNAPPER_CONFIG_DIR: &str = "/etc/snapper/configs";

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INFO_XML_BYTES: u64 = 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;

/// Result of parsing one Snapper config file's text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedConfig {
    /// Parsed key/value entries (later duplicate assignments win, like a shell).
    pub entries: BTreeMap<String, String>,
    /// Non-fatal parse warnings, each prefixed with a 1-based line number.
    pub warnings: Vec<String>,
}

/// Parse shell-like `KEY="value"`, `KEY='value'`, or `KEY=value` lines.
///
/// Comments, blank lines, surrounding whitespace, CRLF line endings, and
/// common backslash escapes in double-quoted values are supported. Malformed
/// lines are skipped and reported in [`ParsedConfig::warnings`]; this function
/// never panics on arbitrary input.
pub fn parse_config_text(content: &str) -> ParsedConfig {
    let mut parsed = ParsedConfig::default();
    for (index, raw_line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_config_line(line) {
            Ok((key, value)) => {
                parsed.entries.insert(key, value);
            }
            Err(message) => {
                parsed
                    .warnings
                    .push(format!("line {line_number}: {message}"));
            }
        }
    }
    parsed
}

fn parse_config_line(line: &str) -> Result<(String, String), String> {
    let bytes = line.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err("empty assignment".to_owned());
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err("expected a shell-style variable name".to_owned());
    }
    let mut index = 1usize;
    while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
        index += 1;
    }
    let key = line[..index].to_owned();
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    if index >= bytes.len() || bytes[index] != b'=' {
        return Err(format!("expected '=' after key `{key}`"));
    }
    index += 1;
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    if index >= bytes.len() {
        return Ok((key, String::new()));
    }
    let value = match bytes[index] {
        b'"' => parse_double_quoted(line, index, &key)?,
        b'\'' => parse_single_quoted(line, index, &key)?,
        _ => parse_unquoted(line, index),
    };
    Ok((key, value))
}

fn check_trailing(line: &str, after: usize, key: &str) -> Result<(), String> {
    let remainder = line[after..].trim_start_matches([' ', '\t']);
    if remainder.is_empty() || remainder.starts_with('#') {
        Ok(())
    } else {
        Err(format!(
            "unexpected trailing characters after quoted value for key `{key}`"
        ))
    }
}

fn parse_double_quoted(line: &str, start: usize, key: &str) -> Result<String, String> {
    let start = start + 1;
    let mut value = String::new();
    let mut chars = line[start..].char_indices();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '"' => {
                check_trailing(line, start + offset + 1, key)?;
                return Ok(value);
            }
            '\\' => match chars.next() {
                Some((_, next)) => match next {
                    '"' | '\\' | '$' | '`' => value.push(next),
                    other => {
                        value.push('\\');
                        value.push(other);
                    }
                },
                None => {
                    return Err(format!(
                        "unterminated escape sequence in value for key `{key}`"
                    ));
                }
            },
            other => value.push(other),
        }
    }
    Err(format!("unterminated double-quoted value for key `{key}`"))
}

fn parse_single_quoted(line: &str, start: usize, key: &str) -> Result<String, String> {
    let rest = &line[start + 1..];
    let Some(offset) = rest.find('\'') else {
        return Err(format!("unterminated single-quoted value for key `{key}`"));
    };
    let value = rest[..offset].to_owned();
    check_trailing(line, start + 1 + offset + 1, key)?;
    Ok(value)
}

fn parse_unquoted(line: &str, start: usize) -> String {
    let rest = &line[start..];
    let mut comment_at = None;
    let mut at_word_boundary = true;
    for (offset, ch) in rest.char_indices() {
        if ch == '#' && at_word_boundary {
            comment_at = Some(offset);
            break;
        }
        at_word_boundary = ch.is_whitespace();
    }
    let raw = match comment_at {
        Some(offset) => &rest[..offset],
        None => rest,
    };
    let raw = raw.trim();
    let mut value = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                value.push(next);
            } else {
                value.push('\\');
            }
        } else {
            value.push(ch);
        }
    }
    value
}

/// Snapper snapshot type from `info.xml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapperSnapshotType {
    /// A standalone snapshot.
    Single,
    /// The pre-snapshot of a pre/post pair.
    Pre,
    /// The post-snapshot of a pre/post pair.
    Post,
}

impl SnapperSnapshotType {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "single" => Some(Self::Single),
            "pre" => Some(Self::Pre),
            "post" => Some(Self::Post),
            _ => None,
        }
    }

    /// Wire name as written in `info.xml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Pre => "pre",
            Self::Post => "post",
        }
    }
}

/// Parsed Snapper `info.xml` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapperInfo {
    /// Snapshot type (`single`, `pre`, or `post`).
    pub snapshot_type: SnapperSnapshotType,
    /// Snapshot number (always > 0).
    pub num: u64,
    /// Creation timestamp normalized to RFC 3339 UTC (`...Z`).
    pub timestamp: String,
    /// Optional description.
    pub description: Option<String>,
    /// Optional cleanup algorithm.
    pub cleanup: Option<String>,
    /// Repeated `<userdata>` key/value pairs.
    pub userdata: BTreeMap<String, String>,
}

/// Convert a Snapper UTC date (`YYYY-MM-DD HH:MM:SS`) to RFC 3339 UTC.
///
/// Validates calendar dates, including Gregorian leap years, and rejects
/// out-of-range time components.
pub fn parse_snapper_date(value: &str) -> Result<String, SnapperError> {
    let value = value.trim();
    let invalid = |message: &str| SnapperError::invalid_date(value, message);
    let bytes = value.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b' '
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid("expected format `YYYY-MM-DD HH:MM:SS`"));
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 7 | 10 | 13 | 16) {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(invalid("expected ASCII digits in date fields"));
        }
    }
    let digits = |start: usize, end: usize| -> u32 {
        bytes[start..end]
            .iter()
            .fold(0u32, |acc, byte| acc * 10 + u32::from(byte - b'0'))
    };
    let year = digits(0, 4);
    let month = digits(5, 7);
    let day = digits(8, 10);
    let hour = digits(11, 13);
    let minute = digits(14, 16);
    let second = digits(17, 19);

    if year == 0 {
        return Err(invalid("year must be between 1 and 9999"));
    }
    if !(1..=12).contains(&month) {
        return Err(invalid("month must be between 1 and 12"));
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return Err(invalid("day is out of range for the month"));
    }
    if hour > 23 {
        return Err(invalid("hour must be between 0 and 23"));
    }
    if minute > 59 {
        return Err(invalid("minute must be between 0 and 59"));
    }
    if second > 59 {
        return Err(invalid("second must be between 0 and 59"));
    }

    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn is_leap_year(year: u32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Parse a Snapper `info.xml` document.
///
/// XML entities and numeric character references are decoded; comments,
/// processing instructions, and CDATA sections are handled. Unknown elements
/// are ignored for forward compatibility, while missing/invalid required
/// fields and malformed XML return a descriptive [`SnapperError`].
pub fn parse_snapper_info_xml(content: &str) -> Result<SnapperInfo, SnapperError> {
    let root = XmlParser::parse_document(content)?;
    if root.name != "snapshot" {
        return Err(SnapperError::invalid_snapshot_info(format!(
            "expected root element <snapshot>, found <{}>",
            root.name
        )));
    }
    if !root.text.trim().is_empty() {
        return Err(SnapperError::invalid_info_xml(
            "unexpected text directly inside <snapshot>",
        ));
    }

    let mut seen = BTreeSet::new();
    let mut type_text: Option<String> = None;
    let mut num_text: Option<String> = None;
    let mut date_text: Option<String> = None;
    let mut description: Option<String> = None;
    let mut cleanup: Option<String> = None;
    let mut userdata = BTreeMap::new();

    for child in &root.children {
        match child.name.as_str() {
            "type" => {
                require_unique(&mut seen, "type")?;
                type_text = Some(simple_text(child)?);
            }
            "num" => {
                require_unique(&mut seen, "num")?;
                num_text = Some(simple_text(child)?);
            }
            "date" => {
                require_unique(&mut seen, "date")?;
                date_text = Some(simple_text(child)?);
            }
            "description" => {
                require_unique(&mut seen, "description")?;
                let text = simple_text(child)?;
                description = if text.is_empty() { None } else { Some(text) };
            }
            "cleanup" => {
                require_unique(&mut seen, "cleanup")?;
                let text = simple_text(child)?;
                cleanup = if text.is_empty() { None } else { Some(text) };
            }
            "userdata" => {
                let (key, value) = parse_userdata(child)?;
                userdata.insert(key, value);
            }
            // Unknown elements are ignored for forward compatibility.
            _ => {}
        }
    }

    let type_text = type_text
        .ok_or_else(|| SnapperError::invalid_snapshot_info("missing required <type> element"))?;
    let snapshot_type = SnapperSnapshotType::parse(&type_text).ok_or_else(|| {
        SnapperError::invalid_snapshot_info(format!(
            "invalid snapshot type {type_text:?}; expected single, pre, or post"
        ))
    })?;

    let num_text = num_text
        .ok_or_else(|| SnapperError::invalid_snapshot_info("missing required <num> element"))?;
    if num_text.is_empty() || !num_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SnapperError::invalid_snapshot_info(format!(
            "invalid snapshot number {num_text:?}"
        )));
    }
    let num: u64 = num_text.parse().map_err(|_| {
        SnapperError::invalid_snapshot_info(format!("snapshot number {num_text:?} is out of range"))
    })?;
    if num == 0 {
        return Err(SnapperError::invalid_snapshot_info(
            "snapshot number must be greater than 0",
        ));
    }

    let date_text = date_text
        .ok_or_else(|| SnapperError::invalid_snapshot_info("missing required <date> element"))?;
    let timestamp = parse_snapper_date(&date_text)?;

    Ok(SnapperInfo {
        snapshot_type,
        num,
        timestamp,
        description,
        cleanup,
        userdata,
    })
}

fn require_unique(
    seen: &mut BTreeSet<&'static str>,
    name: &'static str,
) -> Result<(), SnapperError> {
    if seen.insert(name) {
        Ok(())
    } else {
        Err(SnapperError::invalid_info_xml(format!(
            "duplicate <{name}> element"
        )))
    }
}

fn simple_text(element: &XmlElement) -> Result<String, SnapperError> {
    if !element.children.is_empty() {
        return Err(SnapperError::invalid_info_xml(format!(
            "unexpected nested element inside <{}>",
            element.name
        )));
    }
    Ok(element.text.trim().to_owned())
}

fn parse_userdata(element: &XmlElement) -> Result<(String, String), SnapperError> {
    if !element.text.trim().is_empty() {
        return Err(SnapperError::invalid_info_xml(
            "unexpected text directly inside <userdata>",
        ));
    }
    let mut key: Option<String> = None;
    let mut value: Option<String> = None;
    for child in &element.children {
        match child.name.as_str() {
            "key" => {
                if key.is_some() {
                    return Err(SnapperError::invalid_info_xml(
                        "duplicate <key> element inside <userdata>",
                    ));
                }
                key = Some(simple_text(child)?);
            }
            "value" => {
                if value.is_some() {
                    return Err(SnapperError::invalid_info_xml(
                        "duplicate <value> element inside <userdata>",
                    ));
                }
                value = Some(simple_text(child)?);
            }
            other => {
                return Err(SnapperError::invalid_info_xml(format!(
                    "unexpected <{other}> element inside <userdata>"
                )));
            }
        }
    }
    let key = key
        .ok_or_else(|| SnapperError::invalid_info_xml("missing <key> element inside <userdata>"))?;
    if key.is_empty() {
        return Err(SnapperError::invalid_info_xml(
            "empty <key> element inside <userdata>",
        ));
    }
    let value =
        value.ok_or_else(|| SnapperError::invalid_info_xml("missing <value> inside <userdata>"))?;
    Ok((key, value))
}

#[derive(Debug, Default)]
struct XmlElement {
    name: String,
    text: String,
    children: Vec<XmlElement>,
}

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn parse_document(input: &'a str) -> Result<XmlElement, SnapperError> {
        let mut parser = Self { input, pos: 0 };
        if input.starts_with('\u{feff}') {
            parser.pos = '\u{feff}'.len_utf8();
        }
        parser.skip_misc()?;
        if parser.pos >= input.len() {
            return Err(parser.error_at(parser.pos, "empty XML document"));
        }
        let remaining = parser.remaining();
        if !remaining.starts_with('<') || remaining.starts_with("</") || remaining.starts_with("<!")
        {
            return Err(parser.error_at(parser.pos, "expected root element"));
        }
        let root = parser.parse_element(0)?;
        parser.skip_misc()?;
        if parser.pos < input.len() {
            return Err(
                parser.error_at(parser.pos, "unexpected trailing content after root element")
            );
        }
        Ok(root)
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn error_at(&self, pos: usize, message: impl Into<String>) -> SnapperError {
        let mut line = 1usize;
        let mut column = 1usize;
        for (index, ch) in self.input.char_indices() {
            if index >= pos {
                break;
            }
            if ch == '\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        SnapperError::invalid_info_xml(format!("{} (line {line}, column {column})", message.into()))
    }

    fn skip_whitespace(&mut self) -> bool {
        let start = self.pos;
        let bytes = self.input.as_bytes();
        while self.pos < bytes.len() && matches!(bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
        self.pos != start
    }

    fn skip_comment(&mut self) -> Result<(), SnapperError> {
        let start = self.pos;
        let rest = &self.input[start + 4..];
        match rest.find("-->") {
            Some(offset) => {
                self.pos = start + 4 + offset + 3;
                Ok(())
            }
            None => Err(self.error_at(start, "unterminated XML comment")),
        }
    }

    fn skip_processing_instruction(&mut self) -> Result<(), SnapperError> {
        let start = self.pos;
        let rest = &self.input[start + 2..];
        match rest.find("?>") {
            Some(offset) => {
                self.pos = start + 2 + offset + 2;
                Ok(())
            }
            None => Err(self.error_at(start, "unterminated XML processing instruction")),
        }
    }

    fn skip_misc(&mut self) -> Result<(), SnapperError> {
        loop {
            self.skip_whitespace();
            let remaining = self.remaining();
            if remaining.starts_with("<!--") {
                self.skip_comment()?;
            } else if remaining.starts_with("<?") {
                self.skip_processing_instruction()?;
            } else {
                return Ok(());
            }
        }
    }

    fn parse_name(&mut self) -> Result<String, SnapperError> {
        let start = self.pos;
        let bytes = self.input.as_bytes();
        let Some(&first) = bytes.get(self.pos) else {
            return Err(self.error_at(self.pos, "expected XML name"));
        };
        if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
            return Err(self.error_at(self.pos, "expected XML name"));
        }
        self.pos += 1;
        while let Some(&byte) = bytes.get(self.pos) {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.input[start..self.pos].to_owned())
    }

    fn parse_attribute(&mut self) -> Result<(), SnapperError> {
        let start = self.pos;
        let _name = self.parse_name()?;
        self.skip_whitespace();
        if !self.remaining().starts_with('=') {
            return Err(self.error_at(self.pos, "expected '=' after attribute name"));
        }
        self.pos += 1;
        self.skip_whitespace();
        let Some(quote) = self.remaining().bytes().next() else {
            return Err(self.error_at(self.pos, "unterminated attribute value"));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(self.error_at(self.pos, "attribute value must be quoted"));
        }
        self.pos += 1;
        let value_start = self.pos;
        let Some(offset) = self.remaining().find(quote as char) else {
            return Err(self.error_at(start, "unterminated attribute value"));
        };
        if self.remaining()[..offset].contains('<') {
            return Err(self.error_at(value_start, "unescaped '<' in attribute value"));
        }
        self.pos += offset + 1;
        Ok(())
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, SnapperError> {
        if depth >= MAX_XML_DEPTH {
            return Err(self.error_at(self.pos, "XML nesting is too deep"));
        }
        let start = self.pos;
        if !self.remaining().starts_with('<') {
            return Err(self.error_at(start, "expected '<'"));
        }
        self.pos += 1;
        if matches!(
            self.remaining().as_bytes().first().copied(),
            Some(b'/') | Some(b'!') | Some(b'?')
        ) {
            return Err(self.error_at(start, "expected element start tag"));
        }
        let name = self.parse_name()?;
        let mut self_closing = false;
        loop {
            let had_whitespace = self.skip_whitespace();
            let remaining = self.remaining();
            if remaining.starts_with("/>") {
                self.pos += 2;
                self_closing = true;
                break;
            }
            if remaining.starts_with('>') {
                self.pos += 1;
                break;
            }
            if self.pos >= self.input.len() {
                return Err(self.error_at(start, format!("unclosed start tag <{name}>")));
            }
            if !had_whitespace {
                return Err(self.error_at(self.pos, "expected whitespace before attribute or '>'"));
            }
            self.parse_attribute()?;
        }

        let mut element = XmlElement {
            name,
            text: String::new(),
            children: Vec::new(),
        };
        if self_closing {
            return Ok(element);
        }

        loop {
            if self.pos >= self.input.len() {
                return Err(self.error_at(start, format!("unclosed element <{}>", element.name)));
            }
            let remaining = self.remaining();
            if remaining.starts_with("</") {
                let close_start = self.pos;
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_whitespace();
                if !self.remaining().starts_with('>') {
                    return Err(self.error_at(self.pos, "expected '>' in closing tag"));
                }
                self.pos += 1;
                if close_name != element.name {
                    return Err(self.error_at(
                        close_start,
                        format!(
                            "mismatched closing tag </{close_name}>; expected </{}>",
                            element.name
                        ),
                    ));
                }
                return Ok(element);
            }
            if remaining.starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if remaining.starts_with("<![CDATA[") {
                let cdata_start = self.pos;
                let rest = &self.input[cdata_start + 9..];
                match rest.find("]]>") {
                    Some(offset) => {
                        element.text.push_str(&rest[..offset]);
                        self.pos = cdata_start + 9 + offset + 3;
                        continue;
                    }
                    None => {
                        return Err(self.error_at(cdata_start, "unterminated CDATA section"));
                    }
                }
            }
            if remaining.starts_with("<?") {
                self.skip_processing_instruction()?;
                continue;
            }
            if remaining.starts_with("<!") {
                return Err(
                    self.error_at(self.pos, "unsupported markup declaration inside element")
                );
            }
            if remaining.starts_with('<') {
                let child = self.parse_element(depth + 1)?;
                element.children.push(child);
                continue;
            }
            if remaining.starts_with('&') {
                let (decoded, consumed) = self.parse_entity()?;
                element.text.push(decoded);
                self.pos += consumed;
                continue;
            }
            let Some(ch) = remaining.chars().next() else {
                return Err(self.error_at(self.pos, "unexpected end of input"));
            };
            element.text.push(ch);
            self.pos += ch.len_utf8();
        }
    }

    fn parse_entity(&mut self) -> Result<(char, usize), SnapperError> {
        let start = self.pos;
        let rest = &self.input[start..];
        let Some(semi_offset) = rest.find(';') else {
            return Err(self.error_at(start, "unterminated XML entity reference"));
        };
        let body = &rest[1..semi_offset];
        if body.is_empty() || body.len() > 32 {
            return Err(self.error_at(start, "invalid XML entity reference"));
        }
        let decoded = if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
        {
            parse_character_reference(hex, 16, start, self)?
        } else if let Some(decimal) = body.strip_prefix('#') {
            parse_character_reference(decimal, 10, start, self)?
        } else {
            match body {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            }
        };
        let Some(ch) = decoded else {
            return Err(self.error_at(start, format!("unknown XML entity '&{body};'")));
        };
        Ok((ch, semi_offset + 1))
    }
}

fn parse_character_reference(
    digits: &str,
    radix: u32,
    start: usize,
    parser: &XmlParser<'_>,
) -> Result<Option<char>, SnapperError> {
    let valid_digits = if radix == 16 {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    } else {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    if !valid_digits {
        return Err(parser.error_at(start, "invalid XML numeric character reference"));
    }
    let Ok(code) = u32::from_str_radix(digits, radix) else {
        return Err(parser.error_at(start, "XML character reference is out of range"));
    };
    if code == 0 {
        return Ok(None);
    }
    Ok(char::from_u32(code))
}

/// Discover Snapper live roots and snapshots under `config_dir`.
///
/// Discovery is layout-independent: each config's `SUBVOLUME` is resolved via
/// `resolver`, and Snapper metadata is read relative to that configured path
/// (`<SUBVOLUME>/.snapshots/<num>/info.xml` and `.../snapshot`). Missing or
/// malformed metadata never aborts discovery; problems are collected as
/// warnings.
pub fn discover_snapper(config_dir: &Path, resolver: &dyn SubvolumeResolver) -> SnapperDiscovery {
    let mut state = DiscoveryState::default();
    let entries = match fs::read_dir(config_dir) {
        Ok(entries) => entries,
        Err(err) => {
            state.warn(format!(
                "cannot read Snapper config directory '{}': {err}",
                config_dir.display()
            ));
            return state.discovery;
        }
    };

    let mut config_files: Vec<(String, PathBuf)> = Vec::new();
    for entry_result in entries {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(err) => {
                state.warn(format!(
                    "error listing Snapper config directory '{}': {err}",
                    config_dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        match fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => continue,
            Err(err) => {
                state.warn(format!(
                    "cannot inspect Snapper config '{}': {err}",
                    path.display()
                ));
                continue;
            }
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            state.warn(format!(
                "ignoring Snapper config with non-UTF-8 file name '{}'",
                path.display()
            ));
            continue;
        };
        config_files.push((name, path));
    }
    config_files.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    for (name, path) in config_files {
        discover_config(&name, &path, resolver, &mut state);
    }

    state
        .discovery
        .live_roots
        .sort_by_key(|live_root| live_root.root_id);
    state.discovery.snapshots.sort_by(|left, right| {
        left.root_id
            .cmp(&right.root_id)
            .then_with(|| left.id.cmp(&right.id))
    });
    state.discovery
}

#[derive(Default)]
struct DiscoveryState {
    discovery: SnapperDiscovery,
    live_root_ids: BTreeSet<u64>,
    snapshot_root_ids: BTreeSet<u64>,
    snapshot_ids: BTreeSet<String>,
}

impl DiscoveryState {
    fn warn(&mut self, message: impl Into<String>) {
        self.discovery.warnings.push(message.into());
    }
}

fn discover_config(
    name: &str,
    config_path: &Path,
    resolver: &dyn SubvolumeResolver,
    state: &mut DiscoveryState,
) {
    let metadata = match fs::metadata(config_path) {
        Ok(metadata) => metadata,
        Err(err) => {
            state.warn(format!(
                "config '{name}' ({}): cannot inspect config file: {err}",
                config_path.display()
            ));
            return;
        }
    };
    if metadata.len() > MAX_CONFIG_BYTES {
        state.warn(format!(
            "config '{name}' ({}): file is too large to be a Snapper config",
            config_path.display()
        ));
        return;
    }
    let content = match fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(err) => {
            state.warn(format!(
                "config '{name}' ({}): cannot read config file: {err}",
                config_path.display()
            ));
            return;
        }
    };
    let parsed = parse_config_text(&content);
    for warning in parsed.warnings {
        state.warn(format!(
            "config '{name}' ({}): {warning}",
            config_path.display()
        ));
    }

    let Some(subvolume_value) = parsed.entries.get("SUBVOLUME") else {
        state.warn(format!(
            "config '{name}': missing required SUBVOLUME; skipping config"
        ));
        return;
    };
    if subvolume_value.is_empty() {
        state.warn(format!(
            "config '{name}': SUBVOLUME is empty; skipping config"
        ));
        return;
    }
    let fstype = parsed.entries.get("FSTYPE").map_or("", String::as_str);
    if !fstype.is_empty() && !fstype.eq_ignore_ascii_case("btrfs") {
        state.warn(format!(
            "config '{name}': skipping non-btrfs config (FSTYPE={fstype:?})"
        ));
        return;
    }
    let subvolume = PathBuf::from(subvolume_value);
    if !subvolume.is_absolute() {
        state.warn(format!(
            "config '{name}': SUBVOLUME '{}' is not an absolute path; skipping config",
            subvolume.display()
        ));
        return;
    }

    let live = match resolver.resolve_path(&subvolume) {
        Ok(Some(live)) => live,
        Ok(None) => {
            state.warn(format!(
                "config '{name}': SUBVOLUME '{}' could not be resolved to a Btrfs subvolume; skipping config",
                subvolume.display()
            ));
            return;
        }
        Err(err) => {
            state.warn(format!(
                "config '{name}': failed to resolve SUBVOLUME '{}': {err}",
                subvolume.display()
            ));
            return;
        }
    };
    let live_root_id = live.root_id;
    let live_path = subvolume.to_string_lossy().into_owned();
    if state.live_root_ids.contains(&live_root_id)
        || state.snapshot_root_ids.contains(&live_root_id)
    {
        state.warn(format!(
            "config '{name}': live root id {live_root_id} already discovered; skipping duplicate live root"
        ));
    } else {
        state.live_root_ids.insert(live_root_id);
        state.discovery.live_roots.push(LiveRoot {
            root_id: live_root_id,
            path: live_path,
        });
    }

    let snapshots_dir = subvolume.join(".snapshots");
    match fs::metadata(&snapshots_dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            state.warn(format!(
                "config '{name}': snapshots path '{}' is not a directory; no snapshots discovered",
                snapshots_dir.display()
            ));
            return;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            state.warn(format!(
                "config '{name}': snapshots directory '{}' does not exist; no snapshots discovered",
                snapshots_dir.display()
            ));
            return;
        }
        Err(err) => {
            state.warn(format!(
                "config '{name}': cannot access snapshots directory '{}': {err}",
                snapshots_dir.display()
            ));
            return;
        }
    }

    let container_root_id = match resolver.resolve_path(&snapshots_dir) {
        Ok(Some(container)) => {
            if let Some(parent) = container.parent_root_id
                && parent != live_root_id
            {
                state.warn(format!(
                    "config '{name}': snapshots container '{}' has parent root id {parent}, expected live root id {live_root_id}",
                    snapshots_dir.display()
                ));
            }
            Some(container.root_id)
        }
        Ok(None) => None,
        Err(err) => {
            state.warn(format!(
                "config '{name}': failed to resolve snapshots container '{}': {err}",
                snapshots_dir.display()
            ));
            None
        }
    };

    let read_dir = match fs::read_dir(&snapshots_dir) {
        Ok(read_dir) => read_dir,
        Err(err) => {
            state.warn(format!(
                "config '{name}': cannot list snapshots directory '{}': {err}",
                snapshots_dir.display()
            ));
            return;
        }
    };

    let mut snapshot_dirs: Vec<(u64, String, PathBuf)> = Vec::new();
    for entry_result in read_dir {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(err) => {
                state.warn(format!(
                    "config '{name}': error listing snapshots directory '{}': {err}",
                    snapshots_dir.display()
                ));
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(dir_name) = file_name.to_str() else {
            continue;
        };
        if dir_name.is_empty() || !dir_name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(dir_num) = dir_name.parse::<u64>() else {
            state.warn(format!(
                "config '{name}': ignoring snapshots directory with out-of-range number '{dir_name}'"
            ));
            continue;
        };
        if dir_num == 0 {
            // Snapper's pseudo "current" snapshot; never a real metadata dir.
            continue;
        }
        let dir_path = entry.path();
        match fs::metadata(&dir_path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => continue,
            Err(err) => {
                state.warn(format!(
                    "config '{name}': cannot inspect snapshot directory '{}': {err}",
                    dir_path.display()
                ));
                continue;
            }
        }
        snapshot_dirs.push((dir_num, dir_name.to_owned(), dir_path));
    }
    snapshot_dirs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    for (dir_num, _dir_name, dir_path) in snapshot_dirs {
        discover_snapshot(
            name,
            live_root_id,
            container_root_id,
            dir_num,
            &dir_path,
            resolver,
            state,
        );
    }
}

fn discover_snapshot(
    name: &str,
    live_root_id: u64,
    container_root_id: Option<u64>,
    dir_num: u64,
    dir_path: &Path,
    resolver: &dyn SubvolumeResolver,
    state: &mut DiscoveryState,
) {
    let info_path = dir_path.join("info.xml");
    let metadata = match fs::metadata(&info_path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Snapper reserves empty numeric directories; metadata-less dirs
            // are ignored silently, matching Snapper's own behaviour.
            return;
        }
        Err(err) => {
            state.warn(format!(
                "config '{name}': cannot access '{}': {err}",
                info_path.display()
            ));
            return;
        }
    };
    if !metadata.is_file() {
        state.warn(format!(
            "config '{name}': '{}' is not a regular file; skipping snapshot",
            info_path.display()
        ));
        return;
    }
    if metadata.len() > MAX_INFO_XML_BYTES {
        state.warn(format!(
            "config '{name}': '{}' is too large to be Snapper info.xml; skipping snapshot",
            info_path.display()
        ));
        return;
    }
    let content = match fs::read_to_string(&info_path) {
        Ok(content) => content,
        Err(err) => {
            state.warn(format!(
                "config '{name}': cannot read '{}': {err}",
                info_path.display()
            ));
            return;
        }
    };
    let info = match parse_snapper_info_xml(&content) {
        Ok(info) => info,
        Err(err) => {
            state.warn(format!(
                "config '{name}': skipping snapshot metadata '{}': {err}",
                info_path.display()
            ));
            return;
        }
    };
    if info.num != dir_num {
        state.warn(format!(
            "config '{name}': snapshot directory '{}' has number {dir_num} but info.xml has number {}; using info.xml number",
            dir_path.display(),
            info.num
        ));
    }

    let snapshot_path = dir_path.join("snapshot");
    let resolved = match resolver.resolve_path(&snapshot_path) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => {
            state.warn(format!(
                "config '{name}': snapshot {} path '{}' could not be resolved to a Btrfs subvolume; skipping",
                info.num,
                snapshot_path.display()
            ));
            return;
        }
        Err(err) => {
            state.warn(format!(
                "config '{name}': snapshot {} path '{}' failed to resolve: {err}; skipping",
                info.num,
                snapshot_path.display()
            ));
            return;
        }
    };
    if !resolved.read_only {
        state.warn(format!(
            "config '{name}': snapshot {} at '{}' is not read-only; skipping",
            info.num,
            snapshot_path.display()
        ));
        return;
    }

    if let (Some(container_root_id), Some(parent_root_id)) =
        (container_root_id, resolved.parent_root_id)
        && parent_root_id != container_root_id
    {
        state.warn(format!(
            "config '{name}': snapshot {} path '{}' has parent root id {parent_root_id}, but snapshots container root id is {container_root_id}",
            info.num,
            snapshot_path.display()
        ));
    }

    let snapshot_id = format!("snapper:{name}:{}", info.num);
    if state.snapshot_ids.contains(&snapshot_id) {
        state.warn(format!(
            "config '{name}': duplicate snapshot id '{snapshot_id}'; skipping"
        ));
        return;
    }
    if state.snapshot_root_ids.contains(&resolved.root_id)
        || state.live_root_ids.contains(&resolved.root_id)
    {
        state.warn(format!(
            "config '{name}': snapshot {snapshot_id} root id {} already discovered; skipping duplicate snapshot root",
            resolved.root_id
        ));
        return;
    }

    state.snapshot_ids.insert(snapshot_id.clone());
    state.snapshot_root_ids.insert(resolved.root_id);
    let parent_uuid = resolved.parent_uuid.filter(|uuid| !uuid.trim().is_empty());
    let parent_root_id = resolved.parent_root_id;
    let root_id = resolved.root_id;
    state.discovery.snapshots.push(Snapshot {
        id: snapshot_id,
        root_id,
        parent_root_id,
        source_root_id: Some(live_root_id),
        parent_uuid,
        path: snapshot_path.to_string_lossy().into_owned(),
        manager: "snapper".to_owned(),
        config: Some(name.to_owned()),
        display_name: info.num.to_string(),
        timestamp: Some(info.timestamp),
        description: info.description,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn parses_double_single_and_unquoted_config_values() {
        let parsed = parse_config_text(
            r#"
            # comment
            SUBVOLUME="/"
            FSTYPE='btrfs'
            QGROUP=1/0
            TIMELINE_CREATE = "yes"
            SPACED = 'keep spaces'
            EMPTY =
            EQ_IN_VALUE="a=b"
            "#,
        );
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(
            parsed.entries,
            entries(&[
                ("SUBVOLUME", "/"),
                ("FSTYPE", "btrfs"),
                ("QGROUP", "1/0"),
                ("TIMELINE_CREATE", "yes"),
                ("SPACED", "keep spaces"),
                ("EMPTY", ""),
                ("EQ_IN_VALUE", "a=b"),
            ])
        );
    }

    #[test]
    fn parses_comments_crlf_and_escapes() {
        let parsed = parse_config_text(
            "# heading\r\nSUBVOLUME=\"/mnt/my disk\" # trailing\r\nFSTYPE=btrfs#notcomment\r\nQUOTED=\"a \\\"quote\\\" and \\\\ slash\"\r\nSINGLE='no \\ escapes'\r\nUNQUOTED=value # comment\r\n",
        );
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(parsed.entries["SUBVOLUME"], "/mnt/my disk");
        assert_eq!(parsed.entries["FSTYPE"], "btrfs#notcomment");
        assert_eq!(parsed.entries["QUOTED"], "a \"quote\" and \\ slash");
        assert_eq!(parsed.entries["SINGLE"], "no \\ escapes");
        assert_eq!(parsed.entries["UNQUOTED"], "value");
    }

    #[test]
    fn duplicate_config_keys_use_last_value() {
        let parsed = parse_config_text("SUBVOLUME=/a\nSUBVOLUME=/b\n");
        assert!(parsed.warnings.is_empty());
        assert_eq!(parsed.entries["SUBVOLUME"], "/b");
    }

    #[test]
    fn malformed_config_lines_warn_and_are_skipped() {
        let parsed = parse_config_text(
            "GOOD=1\nno_equals\n1BAD=2\nDOUBLE=\"unterminated\nSINGLE='unterminated\nTRAILING=\"ok\" garbage\nALSO_GOOD = \"yes\"\n",
        );
        assert_eq!(
            parsed.entries,
            entries(&[("GOOD", "1"), ("ALSO_GOOD", "yes")])
        );
        assert_eq!(parsed.warnings.len(), 5, "{:?}", parsed.warnings);
        assert!(parsed.warnings[0].contains("line 2"));
        assert!(parsed.warnings[1].contains("line 3"));
        assert!(parsed.warnings[2].contains("line 4"));
        assert!(parsed.warnings[3].contains("line 5"));
        assert!(parsed.warnings[4].contains("line 6"));
    }

    #[test]
    fn config_parser_never_panics_on_arbitrary_text() {
        for input in [
            "",
            "\0",
            "=\"\"",
            "KEY=\"\\",
            "KEY='",
            "KEY=#",
            "é=value",
            "KEY=\"é\" trailing",
            "KEY=one two three",
            "KEY=\"a\" # comment",
        ] {
            let parsed = parse_config_text(input);
            let _ = parsed.entries;
            let _ = parsed.warnings;
        }
    }

    #[test]
    fn parses_full_snapper_info_xml_with_userdata() {
        let info = parse_snapper_info_xml(
            r#"<?xml version="1.0"?>
<snapshot>
  <type>single</type>
  <num>2639</num>
  <date>2026-12-29 08:30:21</date>
  <description>timeline</description>
  <cleanup>timeline</cleanup>
  <userdata>
    <key>important</key>
    <value>yes</value>
  </userdata>
  <userdata><key>reason</key><value>before upgrade</value></userdata>
</snapshot>
"#,
        )
        .unwrap();
        assert_eq!(info.snapshot_type, SnapperSnapshotType::Single);
        assert_eq!(info.snapshot_type.as_str(), "single");
        assert_eq!(info.num, 2639);
        assert_eq!(info.timestamp, "2026-12-29T08:30:21Z");
        assert_eq!(info.description.as_deref(), Some("timeline"));
        assert_eq!(info.cleanup.as_deref(), Some("timeline"));
        assert_eq!(
            info.userdata,
            entries(&[("important", "yes"), ("reason", "before upgrade")])
        );
    }

    #[test]
    fn parses_all_snapshot_types() {
        for (text, expected) in [
            ("single", SnapperSnapshotType::Single),
            ("pre", SnapperSnapshotType::Pre),
            ("post", SnapperSnapshotType::Post),
        ] {
            let xml = format!(
                "<snapshot><type>{text}</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>"
            );
            assert_eq!(
                parse_snapper_info_xml(&xml).unwrap().snapshot_type,
                expected
            );
        }
    }

    #[test]
    fn optional_info_fields_may_be_missing_or_empty() {
        let minimal =
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>";
        let info = parse_snapper_info_xml(minimal).unwrap();
        assert_eq!(info.description, None);
        assert_eq!(info.cleanup, None);
        assert!(info.userdata.is_empty());

        let empty_fields = "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date><description>  </description><cleanup/></snapshot>";
        let info = parse_snapper_info_xml(empty_fields).unwrap();
        assert_eq!(info.description, None);
        assert_eq!(info.cleanup, None);
    }

    #[test]
    fn decodes_xml_entities_and_numeric_references() {
        let xml = r#"<snapshot>
  <type>single</type>
  <num>7</num>
  <date>2026-01-01 00:00:00</date>
  <description>a &amp; b &lt; c &gt; d &quot;e&quot; &apos;f&apos; &#65; &#x42; &#x1F600;</description>
  <userdata><key>k&amp;1</key><value>&lt;v&gt;</value></userdata>
</snapshot>"#;
        let info = parse_snapper_info_xml(xml).unwrap();
        assert_eq!(
            info.description.as_deref(),
            Some("a & b < c > d \"e\" 'f' A B \u{1F600}")
        );
        assert_eq!(info.userdata, entries(&[("k&1", "<v>")]));
    }

    #[test]
    fn handles_comments_processing_instructions_cdata_and_unknown_elements() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- leading comment -->
<snapshot>
  <?some-pi data?>
  <type>single</type>
  <num> 12 </num>
  <date> 2026-01-02 03:04:05 </date>
  <!-- comment -->
  <description><![CDATA[raw & <text>]]></description>
  <future-extension><nested/></future-extension>
  <userdata><key>k</key><value>v &amp; w</value></userdata>
</snapshot>
<!-- trailing comment -->
"#;
        let info = parse_snapper_info_xml(xml).unwrap();
        assert_eq!(info.num, 12);
        assert_eq!(info.description.as_deref(), Some("raw & <text>"));
        assert_eq!(info.timestamp, "2026-01-02T03:04:05Z");
    }

    #[test]
    fn rejects_malformed_xml_with_clear_errors() {
        let cases = [
            "",
            "   ",
            "not xml",
            "<snapshot>",
            "<snapshot><type>single</type></snaper>",
            "<snapshot><type>single</type>",
            "<snapshot><type>single</snapshot>",
            "<snapshot><type>&bogus;</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>&amp</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>&#xZZ;</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>&#0;</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date>",
            "<snapshot attr=unquoted></snapshot>",
            "<snapshot attr=\"unterminated></snapshot>",
            "<snapshot><!-- unterminated</snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot> trailing",
            "<snapshot></snapshot><snapshot></snapshot>",
            "<snapshot><![CDATA[unterminated</snapshot>",
        ];
        for case in cases {
            let error = parse_snapper_info_xml(case).expect_err(case);
            let message = error.to_string();
            assert!(!message.is_empty(), "empty error for {case:?}");
        }
    }

    #[test]
    fn rejects_deeply_nested_xml_without_stack_overflow() {
        let depth = 2000;
        let mut xml = String::from("<snapshot>");
        for _ in 0..depth {
            xml.push_str("<a>");
        }
        for _ in 0..depth {
            xml.push_str("</a>");
        }
        xml.push_str("</snapshot>");
        let error = parse_snapper_info_xml(&xml).expect_err("deep XML should be rejected");
        assert!(error.to_string().contains("too deep"), "{error}");
    }

    #[test]
    fn rejects_schema_errors_in_info_xml() {
        let cases = [
            "<not-snapshot/>",
            "<snapshot><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>bogus</type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><num>abc</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><num>0</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><num>1</num></snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date><type>single</type></snapshot>",
            "<snapshot><type><nested>single</nested></type><num>1</num><date>2026-01-01 00:00:00</date></snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date><userdata><key>k</key></userdata></snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date><userdata><value>v</value></userdata></snapshot>",
            "<snapshot><type>single</type><num>1</num><date>2026-01-01 00:00:00</date><userdata><key></key><value>v</value></userdata></snapshot>",
        ];
        for case in cases {
            let error = parse_snapper_info_xml(case).expect_err(case);
            assert!(!error.to_string().is_empty(), "empty error for {case:?}");
        }
    }

    #[test]
    fn converts_valid_dates_to_rfc3339_utc() {
        assert_eq!(
            parse_snapper_date("2026-12-29 08:30:21").unwrap(),
            "2026-12-29T08:30:21Z"
        );
        assert_eq!(
            parse_snapper_date("2026-01-02 03:04:05").unwrap(),
            "2026-01-02T03:04:05Z"
        );
        assert_eq!(
            parse_snapper_date(" 2024-02-29 23:59:59 ").unwrap(),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(
            parse_snapper_date("2000-02-29 00:00:00").unwrap(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            parse_snapper_date("9999-12-31 23:59:59").unwrap(),
            "9999-12-31T23:59:59Z"
        );
    }

    #[test]
    fn rejects_invalid_dates_and_ranges() {
        let cases = [
            "2023-02-29 00:00:00", // not a leap year
            "1900-02-29 00:00:00", // century non-leap
            "2100-02-29 00:00:00",
            "2026-04-31 00:00:00",
            "2026-00-10 00:00:00",
            "2026-13-10 00:00:00",
            "2026-01-00 00:00:00",
            "2026-01-32 00:00:00",
            "2026-01-01 24:00:00",
            "2026-01-01 00:60:00",
            "2026-01-01 00:00:60",
            "0000-01-01 00:00:00",
            "2026-1-01 00:00:00",
            "2026-01-01T00:00:00",
            "2026-01-01 00:00",
            "not a date at all",
            "2026-01-01 00:00:00Z",
            "2026-01-01 00:00:0x",
        ];
        for case in cases {
            assert!(
                parse_snapper_date(case).is_err(),
                "expected {case:?} to be rejected"
            );
        }
    }
}
