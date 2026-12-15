// Copyright (c) 2026 OVIA. All rights reserved.
// Developed and owned by OVIA. OVIA retains all licensing rights.
// Licensed directly by OVIA on licence-fee or monthly terms only.
// The tool is licensed, not sold; no ownership is transferred.
//
// CI/CD compromise posture checker. Rust port of the OVIA Python
// checker cicd_posture_check.py, behaviour matched check for check.
//
// Reads an operator-supplied JSON inventory of an organisation's own
// GitHub organisation and CI configuration and scores the posture
// against the compromise path disclosed by 1Password for the November
// 2026 incident on the vendor's own corporate GitHub account: one
// employee account was compromised, and that single account reached
// source code, pushed malicious code toward backend services, opened
// CI/CD access and downloaded a subset of customer administrative
// metadata. Vault contents were never accessible, by design. The
// product held; the pipeline around the product did not.
//
// Every check maps to a step of that path:
//
// - one human account with standing access (checks 1 and 2),
// - push rights to production paths (check 4),
// - CI defaults and third-party code within reach (checks 5 and 6),
// - runners and environment secrets within reach (checks 7 and 8),
// - tokens that outlive attention (check 3).
//
// LOCAL ONLY. The inventory is exported and supplied by the operator.
// The checker verifies nothing live, calls no API, opens no network
// connection and runs no external command. Standard library only.
// A field missing from the inventory is treated as unknown and is
// flagged honestly, never passed silently.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// JSON value model, parser and serializer (standard library only)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// Sentinel for a key absent from an object, matching the Python
/// original's MISSING object. Kept apart from Json::Null because the
/// original treats a missing key and an explicit null alike at the
/// _is_missing gate, while other gates still distinguish them.
#[derive(Clone, Debug, PartialEq)]
enum Val {
    Missing,
    Present(Json),
}

impl Val {
    fn as_json(&self) -> Option<&Json> {
        match self {
            Val::Present(j) => Some(j),
            Val::Missing => None,
        }
    }
}

#[derive(Debug)]
struct ParseError {
    msg: String,
    pos: usize,
}

impl ParseError {
    fn render(&self, text: &str) -> String {
        let mut line = 1usize;
        let mut col = 1usize;
        for (i, ch) in text.char_indices() {
            if i >= self.pos {
                break;
            }
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        format!(
            "{}: line {} column {} (char {})",
            self.msg, line, col, self.pos
        )
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser {
            bytes: text.as_bytes(),
            text,
            pos: 0,
        }
    }

    fn err(&self, msg: &str, pos: usize) -> ParseError {
        ParseError {
            msg: msg.to_string(),
            pos,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse(&mut self) -> Result<Json, ParseError> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("Extra data", self.pos));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<Json, ParseError> {
        self.skip_ws();
        match self.peek() {
            None => Err(self.err("Expecting value", self.pos)),
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => self.parse_literal("true", Json::Bool(true)),
            Some(b'f') => self.parse_literal("false", Json::Bool(false)),
            Some(b'n') => self.parse_literal("null", Json::Null),
            Some(b'N') => self.parse_literal("NaN", Json::Float(f64::NAN)),
            Some(b'I') => self.parse_literal("Infinity", Json::Float(f64::INFINITY)),
            Some(b'-') => {
                if self.text[self.pos..].starts_with("-Infinity") {
                    self.pos += "-Infinity".len();
                    Ok(Json::Float(f64::NEG_INFINITY))
                } else {
                    self.parse_number()
                }
            }
            Some(c) if c.is_ascii_digit() => self.parse_number(),
            Some(_) => Err(self.err("Expecting value", self.pos)),
        }
    }

    fn parse_literal(&mut self, word: &str, value: Json) -> Result<Json, ParseError> {
        if self.text[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("Expecting value", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<Json, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(c) = self.peek() {
            match c {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' => {
                    is_float = true;
                    self.pos += 1;
                }
                b'+' | b'-' => self.pos += 1,
                _ => break,
            }
        }
        let slice = &self.text[start..self.pos];
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(Json::Int(i));
            }
        }
        match slice.parse::<f64>() {
            Ok(f) => Ok(Json::Float(f)),
            Err(_) => Err(self.err("Expecting value", start)),
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        // Assumes the current byte is the opening quote.
        let start = self.pos;
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => {
                    return Err(
                        self.err("Unterminated string starting at", start)
                    )
                }
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let esc_pos = self.pos;
                    match self.peek() {
                        None => {
                            return Err(
                                self.err("Unterminated string starting at", start)
                            )
                        }
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{0008}'),
                        Some(b'f') => out.push('\u{000C}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            self.pos += 1;
                            let hi = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // High surrogate; a low surrogate may follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    let cp = 0x10000u32
                                        + (((hi as u32) - 0xD800) << 10)
                                        + ((lo as u32) - 0xDC00);
                                    out.push(
                                        char::from_u32(cp)
                                            .unwrap_or('\u{FFFD}'),
                                    );
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                out.push('\u{FFFD}');
                            } else {
                                out.push(
                                    char::from_u32(hi as u32)
                                        .unwrap_or('\u{FFFD}'),
                                );
                            }
                            continue;
                        }
                        Some(_) => {
                            return Err(self.err("Invalid \\escape", esc_pos))
                        }
                    }
                    self.pos += 1;
                }
                Some(c) if c < 0x20 => {
                    return Err(self.err("Invalid control character at", self.pos))
                }
                Some(_) => {
                    // Consume one UTF-8 character.
                    let ch_len = utf8_len(self.bytes[self.pos]);
                    let end = (self.pos + ch_len).min(self.text.len());
                    out.push_str(&self.text[self.pos..end]);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let start = self.pos;
        let mut value: u16 = 0;
        for _ in 0..4 {
            match self.peek() {
                Some(c) if c.is_ascii_hexdigit() => {
                    value = value * 16 + (c as char).to_digit(16).unwrap() as u16;
                    self.pos += 1;
                }
                _ => return Err(self.err("Invalid \\uXXXX escape", start)),
            }
        }
        Ok(value)
    }

    fn parse_object(&mut self) -> Result<Json, ParseError> {
        self.pos += 1; // consume '{'
        let mut entries: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err(
                    "Expecting property name enclosed in double quotes",
                    self.pos,
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("Expecting ':' delimiter", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            // Python dicts keep the first position and the last value
            // for a repeated key; mirror that.
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                entries.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                _ => return Err(self.err("Expecting ',' delimiter", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, ParseError> {
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.err("Expecting ',' delimiter", self.pos)),
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

fn escape_json_string(text: &str, out: &mut String) {
    // Matches Python json.dumps with ensure_ascii=True.
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x7F => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    let _ = write!(out, "\\u{:04x}", cp);
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    let _ = write!(out, "\\u{:04x}\\u{:04x}", hi, lo);
                }
            }
        }
    }
    out.push('"');
}

fn fmt_float(f: f64) -> String {
    // Matches Python str(float) for the values an inventory carries.
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }
    if f == f.trunc() && f.abs() < 1e16 {
        format!("{:.1}", f)
    } else {
        format!("{}", f)
    }
}

fn dump_json(value: &Json, indent: Option<usize>, out: &mut String) {
    // Matches Python json.dumps(value, indent=2) when indent is set,
    // and json.dumps(value) plain form otherwise.
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(i) => {
            let _ = write!(out, "{}", i);
        }
        Json::Float(f) => {
            if f.is_nan() {
                out.push_str("NaN");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
            } else if *f == f.trunc() && f.abs() < 1e16 {
                let _ = write!(out, "{:.1}", f);
            } else {
                let _ = write!(out, "{}", f);
            }
        }
        Json::Str(s) => escape_json_string(s, out),
        Json::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Some(ind) = indent {
                    out.push('\n');
                    for _ in 0..=ind {
                        out.push_str("  ");
                    }
                } else {
                    out.push(' ');
                }
                dump_json(item, indent.map(|i| i + 1), out);
            }
            if let Some(ind) = indent {
                out.push('\n');
                for _ in 0..ind {
                    out.push_str("  ");
                }
            } else {
                out.push(' ');
            }
            out.push(']');
        }
        Json::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Some(ind) = indent {
                    out.push('\n');
                    for _ in 0..=ind {
                        out.push_str("  ");
                    }
                } else {
                    out.push(' ');
                }
                escape_json_string(key, out);
                out.push_str(": ");
                dump_json(val, indent.map(|i| i + 1), out);
            }
            if let Some(ind) = indent {
                out.push('\n');
                for _ in 0..ind {
                    out.push_str("  ");
                }
            }
            out.push('}');
        }
    }
}

// ---------------------------------------------------------------------------
// Inventory helpers, mirroring the Python semantics of the original
// ---------------------------------------------------------------------------

fn get<'a>(record: &'a Val, key: &str) -> Val {
    if let Val::Present(Json::Obj(entries)) = record {
        for (k, v) in entries {
            if k == key {
                return Val::Present(v.clone());
            }
        }
    }
    Val::Missing
}

fn is_missing(value: &Val) -> bool {
    matches!(value, Val::Missing | Val::Present(Json::Null))
}

fn as_list(value: &Val) -> Vec<Val> {
    if let Val::Present(Json::Arr(items)) = value {
        items.iter().map(|j| Val::Present(j.clone())).collect()
    } else {
        Vec::new()
    }
}

fn is_truthy(value: &Val) -> bool {
    match value {
        Val::Missing => false,
        Val::Present(Json::Null) => false,
        Val::Present(Json::Bool(b)) => *b,
        Val::Present(Json::Int(i)) => *i != 0,
        Val::Present(Json::Float(f)) => *f != 0.0,
        Val::Present(Json::Str(s)) => !s.is_empty(),
        Val::Present(Json::Arr(items)) => !items.is_empty(),
        Val::Present(Json::Obj(entries)) => !entries.is_empty(),
    }
}

/// Python `value or default`.
fn or_default(value: &Val, default: &str) -> Val {
    if is_truthy(value) {
        value.clone()
    } else {
        Val::Present(Json::Str(default.to_string()))
    }
}

/// Python str(value) for the value shapes an inventory carries.
fn py_str(value: &Val) -> String {
    match value {
        Val::Missing => "None".to_string(),
        Val::Present(Json::Null) => "None".to_string(),
        Val::Present(Json::Bool(true)) => "True".to_string(),
        Val::Present(Json::Bool(false)) => "False".to_string(),
        Val::Present(Json::Int(i)) => i.to_string(),
        Val::Present(Json::Float(f)) => fmt_float(*f),
        Val::Present(Json::Str(s)) => s.clone(),
        Val::Present(Json::Arr(items)) => {
            let parts: Vec<String> = items
                .iter()
                .map(|j| py_repr(&Val::Present(j.clone())))
                .collect();
            format!("[{}]", parts.join(", "))
        }
        Val::Present(Json::Obj(entries)) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}: {}",
                        py_repr(&Val::Present(Json::Str(k.clone()))),
                        py_repr(&Val::Present(v.clone()))
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_repr(value: &Val) -> String {
    match value {
        Val::Present(Json::Str(s)) => {
            // Python repr of a string prefers single quotes.
            let escaped = s
                .replace('\\', "\\\\")
                .replace('\'', "\\'")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t");
            format!("'{}'", escaped)
        }
        other => py_str(other),
    }
}

fn norm(value: &Val) -> String {
    py_str(value)
        .trim()
        .to_lowercase()
        .replace('-', "_")
        .replace(' ', "_")
}

/// Numeric view of a value. Python isinstance(True, int) holds, so a
/// JSON true counts as the number 1 wherever the original asks
/// isinstance(value, (int, float)).
fn num_value(value: &Val) -> Option<f64> {
    match value {
        Val::Present(Json::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
        Val::Present(Json::Int(i)) => Some(*i as f64),
        Val::Present(Json::Float(f)) => Some(*f),
        _ => None,
    }
}

fn is_false(value: &Val) -> bool {
    matches!(value, Val::Present(Json::Bool(false)))
}

fn is_true(value: &Val) -> bool {
    matches!(value, Val::Present(Json::Bool(true)))
}

fn is_str(value: &Val) -> bool {
    matches!(value, Val::Present(Json::Str(_)))
}

/// A repo counts as a release / production repo when marked so,
/// or when an environment named production hangs off the repo.
fn is_production_repo(repo: &Val) -> bool {
    let marker = get(repo, "production");
    if let Val::Present(Json::Bool(b)) = marker {
        return b;
    }
    for env in as_list(&get(repo, "environments")) {
        let name = get(&env, "name");
        if let Val::Present(Json::Str(s)) = &name {
            if s.to_lowercase().contains("production") {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq)]
struct Finding {
    check: String,
    severity: String,
    evidence: String,
}

fn finding(check: &str, severity: &str, evidence: String) -> Finding {
    Finding {
        check: check.to_string(),
        severity: severity.to_string(),
        evidence,
    }
}

fn unknown(check: &str, what: &str) -> Finding {
    finding(
        check,
        "unknown",
        format!(
            "{} is missing from the supplied inventory, so the point \
             cannot be verified. Flagged rather than passed.",
            what
        ),
    )
}

// ---------------------------------------------------------------------------
// Check 1 -- single-account blast radius
// ---------------------------------------------------------------------------

fn check_blast_radius(inv: &Val) -> Vec<Finding> {
    let name = "Single-account blast radius";
    let mut findings = Vec::new();
    let org = get(inv, "organisation");
    if is_missing(&org) {
        findings.push(unknown(name, "The organisation record"));
        return findings;
    }
    let sso = get(&org, "sso_enforced");
    let tfa_required = get(&org, "two_factor_required");
    if is_missing(&sso) {
        findings.push(unknown(name, "organisation.sso_enforced"));
    }
    if is_missing(&tfa_required) {
        findings.push(unknown(name, "organisation.two_factor_required"));
    }
    let mut org_weaknesses = 0;
    if is_false(&sso) {
        org_weaknesses += 1;
    }
    if is_false(&tfa_required) {
        org_weaknesses += 1;
    }
    let combined = org_weaknesses >= 2;
    if is_false(&sso) {
        findings.push(finding(
            name,
            if combined { "critical" } else { "high" },
            "SSO is not enforced for the organisation, so a \
             compromised personal credential path stays open beside \
             the managed identity path."
                .to_string(),
        ));
    }
    if is_false(&tfa_required) {
        findings.push(finding(
            name,
            if combined { "critical" } else { "high" },
            "Two-factor authentication is not required org-wide, so \
             account strength depends on each member's own choice."
                .to_string(),
        ));
    }
    for member in as_list(&get(inv, "members")) {
        let role = norm(&or_default(&get(&member, "role"), ""));
        if role != "owner" && role != "admin" {
            continue;
        }
        let tfa = get(&member, "two_factor_enabled");
        let login = py_str(&or_default(&get(&member, "login"), "(unnamed member)"));
        if is_missing(&tfa) {
            findings.push(unknown(
                name,
                &format!("two_factor_enabled for {} {}", role, login),
            ));
        } else if is_false(&tfa) {
            findings.push(finding(
                name,
                if !is_true(&tfa_required) {
                    "critical"
                } else {
                    "high"
                },
                format!(
                    "{} {} holds standing {} access with two-factor \
                     authentication disabled. One compromised account \
                     at that level reaches source, pushes and CI \
                     settings in a single step.",
                    role, login, role
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 2 -- stale access
// ---------------------------------------------------------------------------

fn check_stale_access(inv: &Val) -> Vec<Finding> {
    let name = "Stale access";
    let mut findings = Vec::new();
    let members = get(inv, "members");
    if is_missing(&members) {
        findings.push(unknown(name, "The members list"));
        return findings;
    }
    for member in as_list(&members) {
        let login = py_str(&or_default(&get(&member, "login"), "(unnamed member)"));
        let role = norm(&or_default(&get(&member, "role"), "member"));
        let days = get(&member, "last_active_days");
        let days_num = match num_value(&days) {
            Some(n) if !is_missing(&days) => n,
            _ => {
                findings.push(unknown(
                    name,
                    &format!("last_active_days for member {}", login),
                ));
                continue;
            }
        };
        if days_num <= 90.0 {
            continue;
        }
        let days_text = py_str(&days);
        if role == "owner" || role == "admin" {
            findings.push(finding(
                name,
                "critical",
                format!(
                    "{} {} has been inactive for {} days while holding \
                     {} access. Dormant privileged accounts are standing \
                     keys nobody watches.",
                    role, login, days_text, role
                ),
            ));
        } else {
            let kind = if is_true(&get(&member, "outside_collaborator")) {
                "outside collaborator"
            } else {
                "member"
            };
            findings.push(finding(
                name,
                "high",
                format!(
                    "{} {} has been inactive for {} days while still \
                     holding access.",
                    kind, login, days_text
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 3 -- over-broad tokens
// ---------------------------------------------------------------------------

const BROAD_SCOPES: [&str; 2] = ["repo", "admin"];

fn check_tokens(inv: &Val) -> Vec<Finding> {
    let name = "Over-broad tokens";
    let mut findings = Vec::new();
    let tokens = get(inv, "tokens");
    if is_missing(&tokens) {
        findings.push(unknown(name, "The tokens list"));
        return findings;
    }
    for token in as_list(&tokens) {
        let ttype = py_str(&or_default(&get(&token, "type"), "(unspecified type)"));
        let owner = py_str(&or_default(
            &get(&token, "owner"),
            "(unspecified owner)",
        ));
        let label = format!("{} held by {}", ttype, owner);
        let scopes: Vec<String> = as_list(&get(&token, "scopes"))
            .iter()
            .map(|s| py_str(s).to_lowercase())
            .collect();
        if ttype.to_lowercase().contains("classic") {
            let mut broad: Vec<String> = scopes
                .iter()
                .filter(|s| {
                    BROAD_SCOPES.iter().any(|b| {
                        s.as_str() == *b
                            || s.starts_with(&format!("{}:", b))
                            || s.starts_with(&format!("{}_", b))
                    })
                })
                .cloned()
                .collect();
            broad.sort();
            broad.dedup();
            if !broad.is_empty() {
                findings.push(finding(
                    name,
                    "high",
                    format!(
                        "{} carries broad scopes ({}). A classic PAT with \
                         repo or admin scope turns one leaked token into \
                         source and settings access.",
                        label,
                        broad.join(", ")
                    ),
                ));
            }
        }
        if ttype.to_lowercase().contains("deploy")
            && scopes.iter().any(|s| s == "write")
        {
            let repo = get(&token, "repo");
            let where_part = if is_str(&repo) {
                format!(" on repo {}", py_str(&repo))
            } else {
                String::new()
            };
            findings.push(finding(
                name,
                "high",
                format!(
                    "{} is a deploy key with write access{}. Write \
                     deploy keys bypass the review path a human push \
                     would face.",
                    label, where_part
                ),
            ));
        }
        let age = get(&token, "age_days");
        match num_value(&age) {
            Some(age_num) if !is_missing(&age) => {
                if age_num > 180.0 {
                    findings.push(finding(
                        name,
                        "medium",
                        format!(
                            "{} is {} days old. Long-lived tokens outlive the \
                             attention that created them.",
                            label,
                            py_str(&age)
                        ),
                    ));
                }
            }
            _ => {
                findings.push(unknown(name, &format!("age_days for {}", label)));
            }
        }
        let expires = get(&token, "expires");
        if is_missing(&expires) {
            findings.push(unknown(name, &format!("expires for {}", label)));
        } else if is_false(&expires) {
            findings.push(finding(
                name,
                "high",
                format!(
                    "{} never expires. A token without an expiry date \
                     stays valid until somebody remembers the token \
                     exists.",
                    label
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 4 -- unprotected release paths
// ---------------------------------------------------------------------------

fn check_release_paths(inv: &Val) -> Vec<Finding> {
    let name = "Unprotected release paths";
    let mut findings = Vec::new();
    let repos = get(inv, "repos");
    if is_missing(&repos) {
        findings.push(unknown(name, "The repos list"));
        return findings;
    }
    for repo in as_list(&repos) {
        let rname = py_str(&or_default(&get(&repo, "name"), "(unnamed repo)"));
        let bp = get(&repo, "branch_protection");
        let bp_is_dict = matches!(bp.as_json(), Some(Json::Obj(_)));
        if is_missing(&bp) || !bp_is_dict {
            findings.push(unknown(
                name,
                &format!("branch_protection for repo {}", rname),
            ));
            continue;
        }
        let protected = get(&bp, "protected");
        let reviews_on = get(&bp, "required_reviews");
        let review_count = get(&bp, "required_review_count");
        let zero_reviews = is_false(&reviews_on)
            || matches!(num_value(&review_count), Some(n) if n <= 0.0);
        if is_missing(&protected) {
            findings.push(unknown(
                name,
                &format!("branch_protection.protected for repo {}", rname),
            ));
        } else if is_false(&protected) {
            findings.push(finding(
                name,
                "high",
                format!(
                    "Repo {}: default branch is unprotected, so a push \
                     from any account with write access lands directly.",
                    rname
                ),
            ));
        }
        if is_missing(&reviews_on) && is_missing(&review_count) {
            findings.push(unknown(
                name,
                &format!("required review settings for repo {}", rname),
            ));
        } else if zero_reviews {
            findings.push(finding(
                name,
                "high",
                format!(
                    "Repo {}: zero required reviews on the default \
                     branch, so no second pair of eyes stands between a \
                     push and production.",
                    rname
                ),
            ));
        }
        if is_false(&protected) && zero_reviews {
            findings.push(finding(
                name,
                "critical",
                format!(
                    "Repo {}: unprotected default branch combined with \
                     zero required reviews. A single compromised account \
                     pushes straight to the release path, exactly the \
                     step the November 2026 incident turned on.",
                    rname
                ),
            ));
        }
        let codeowners = get(&bp, "codeowners_enforced");
        if is_missing(&codeowners) {
            findings.push(unknown(
                name,
                &format!("codeowners_enforced for repo {}", rname),
            ));
        } else if is_false(&codeowners) {
            findings.push(finding(
                name,
                "high",
                format!(
                    "Repo {}: CODEOWNERS is not enforced, so changes to \
                     owned paths need no approval from the named owners.",
                    rname
                ),
            ));
        }
        let signed = get(&bp, "signed_commits_required");
        if is_missing(&signed) {
            findings.push(unknown(
                name,
                &format!("signed_commits_required for repo {}", rname),
            ));
        } else if is_false(&signed) {
            findings.push(finding(
                name,
                "high",
                format!(
                    "Repo {}: unsigned commits are allowed on the \
                     release path, so commit authorship rests on a \
                     self-declared name.",
                    rname
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 5 -- CI permission defaults
// ---------------------------------------------------------------------------

fn check_ci_defaults(inv: &Val) -> Vec<Finding> {
    let name = "CI permission defaults";
    let mut findings = Vec::new();
    let repos = get(inv, "repos");
    if is_missing(&repos) {
        findings.push(unknown(name, "The repos list"));
        return findings;
    }
    for repo in as_list(&repos) {
        let rname = py_str(&or_default(&get(&repo, "name"), "(unnamed repo)"));
        let perms = get(&repo, "default_workflow_permissions");
        if is_missing(&perms) {
            findings.push(unknown(
                name,
                &format!("default_workflow_permissions for repo {}", rname),
            ));
        } else if norm(&perms) == "write" {
            findings.push(finding(
                name,
                "high",
                format!(
                    "Repo {}: default workflow token permissions are \
                     set to write, so every workflow run starts with \
                     write access whether the job needs write access \
                     or not.",
                    rname
                ),
            ));
        }
        let policy = get(&repo, "actions_policy");
        if is_missing(&policy) {
            findings.push(unknown(
                name,
                &format!("actions_policy for repo {}", rname),
            ));
        } else if norm(&policy) == "all" {
            findings.push(finding(
                name,
                "medium",
                format!(
                    "Repo {}: the actions policy allows all third-party \
                     actions{}, so any published action may run inside \
                     the pipeline.",
                    rname,
                    if is_production_repo(&repo) {
                        " on a production repo"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 6 -- unpinned third-party actions
// ---------------------------------------------------------------------------

fn check_unpinned_actions(inv: &Val) -> Vec<Finding> {
    let name = "Unpinned third-party actions";
    let mut findings = Vec::new();
    let repos = get(inv, "repos");
    if is_missing(&repos) {
        findings.push(unknown(name, "The repos list"));
        return findings;
    }
    for repo in as_list(&repos) {
        let rname = py_str(&or_default(&get(&repo, "name"), "(unnamed repo)"));
        let production = is_production_repo(&repo);
        for action in as_list(&get(&repo, "third_party_actions")) {
            let uses = py_str(&or_default(&get(&action, "uses"), "(unnamed action)"));
            let pinned = get(&action, "pinned_to");
            if is_missing(&pinned) {
                findings.push(unknown(
                    name,
                    &format!("pinned_to for action {} in repo {}", uses, rname),
                ));
            } else {
                let pinned_norm = norm(&pinned);
                if pinned_norm == "tag" || pinned_norm == "branch" {
                    findings.push(finding(
                        name,
                        if production { "high" } else { "medium" },
                        format!(
                            "Repo {}: action {} is pinned to a {}, not a full \
                             commit SHA. Tags and branches move, so the code \
                             that runs tomorrow need not be the code that \
                             was reviewed today{}.",
                            rname,
                            uses,
                            pinned_norm,
                            if production {
                                " -- on a production repo"
                            } else {
                                ""
                            }
                        ),
                    ));
                }
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 7 -- self-hosted runners on public repos
// ---------------------------------------------------------------------------

fn check_runners(inv: &Val) -> Vec<Finding> {
    let name = "Self-hosted runners on public repos";
    let mut findings = Vec::new();
    let repos = get(inv, "repos");
    if is_missing(&repos) {
        findings.push(unknown(name, "The repos list"));
        return findings;
    }
    for repo in as_list(&repos) {
        let rname = py_str(&or_default(&get(&repo, "name"), "(unnamed repo)"));
        let runners = get(&repo, "self_hosted_runners");
        let mut public = get(&repo, "public_repo");
        if is_missing(&public) {
            let visibility = get(&repo, "visibility");
            if let Val::Present(Json::Str(s)) = &visibility {
                public = Val::Present(Json::Bool(
                    s.trim().to_lowercase() == "public",
                ));
            }
        }
        if is_missing(&runners) {
            findings.push(unknown(
                name,
                &format!("self_hosted_runners for repo {}", rname),
            ));
            continue;
        }
        if is_missing(&public) {
            findings.push(unknown(
                name,
                &format!("public_repo for repo {}", rname),
            ));
            continue;
        }
        if is_true(&runners) && is_true(&public) {
            findings.push(finding(
                name,
                "critical",
                format!(
                    "Repo {} is public and uses self-hosted runners. \
                     Fork pull-request code can execute on the \
                     operator's own machines, inside the network the \
                     pipeline was meant to protect.",
                    rname
                ),
            ));
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Check 8 -- environment gates and secret rotation
// ---------------------------------------------------------------------------

fn check_environment_gates(inv: &Val) -> Vec<Finding> {
    let name = "Environment gates and secret rotation";
    let mut findings = Vec::new();
    let repos = get(inv, "repos");
    if is_missing(&repos) {
        findings.push(unknown(name, "The repos list"));
        return findings;
    }
    for repo in as_list(&repos) {
        let rname = py_str(&or_default(&get(&repo, "name"), "(unnamed repo)"));
        for env in as_list(&get(&repo, "environments")) {
            let ename_val = get(&env, "name");
            let ename = py_str(&or_default(&ename_val, "(unnamed environment)"));
            let env_is_production = match &ename_val {
                Val::Present(Json::Str(s)) => {
                    s.to_lowercase().contains("production")
                }
                _ => false,
            };
            let reviewers = get(&env, "required_reviewers");
            let secrets_count = get(&env, "secrets_count");
            if env_is_production {
                if is_missing(&reviewers) {
                    findings.push(unknown(
                        name,
                        &format!(
                            "required_reviewers for environment {} in \
                             repo {}",
                            ename, rname
                        ),
                    ));
                } else if is_false(&reviewers) {
                    if let Some(n) = num_value(&secrets_count) {
                        if n > 0.0 {
                            findings.push(finding(
                                name,
                                "high",
                                format!(
                                    "Repo {}: production environment {} holds \
                                     {} secrets with no required reviewers, so \
                                     any workflow run reaches production secrets \
                                     with no human gate.",
                                    rname,
                                    ename,
                                    py_str(&secrets_count)
                                ),
                            ));
                        }
                    }
                }
            }
        }
        for secret in as_list(&get(&repo, "secrets")) {
            let sname = py_str(&or_default(&get(&secret, "name"), "(unnamed secret)"));
            let rotated = get(&secret, "last_rotated_days");
            match num_value(&rotated) {
                Some(n) if !is_missing(&rotated) => {
                    if n > 365.0 {
                        findings.push(finding(
                            name,
                            "medium",
                            format!(
                                "Repo {}: secret {} was last rotated {} days \
                                 ago. Secrets older than a year outlive staff \
                                 changes, vendor changes and incident reviews.",
                                rname,
                                sname,
                                py_str(&rotated)
                            ),
                        ));
                    }
                }
                _ => {
                    findings.push(unknown(
                        name,
                        &format!(
                            "last_rotated_days for secret {} in repo {}",
                            sname, rname
                        ),
                    ));
                }
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Scoring and reporting
// ---------------------------------------------------------------------------

struct CheckResult {
    check: String,
    status: String,
    findings: Vec<Finding>,
}

struct Summary {
    passed: usize,
    total: usize,
    critical: usize,
    high: usize,
    medium: usize,
    unknown: usize,
    verdict: String,
}

const CHECK_NAMES: [&str; 8] = [
    "Single-account blast radius",
    "Stale access",
    "Over-broad tokens",
    "Unprotected release paths",
    "CI permission defaults",
    "Unpinned third-party actions",
    "Self-hosted runners on public repos",
    "Environment gates and secret rotation",
];

fn check_inventory(inv: &Val) -> Result<Vec<CheckResult>, String> {
    if !matches!(inv.as_json(), Some(Json::Obj(_))) {
        return Err(
            "Top level of the inventory must be a JSON object.".to_string()
        );
    }
    let all_findings: Vec<Vec<Finding>> = vec![
        check_blast_radius(inv),
        check_stale_access(inv),
        check_tokens(inv),
        check_release_paths(inv),
        check_ci_defaults(inv),
        check_unpinned_actions(inv),
        check_runners(inv),
        check_environment_gates(inv),
    ];
    let mut results = Vec::new();
    for (name, findings) in CHECK_NAMES.iter().zip(all_findings) {
        results.push(CheckResult {
            check: name.to_string(),
            status: if findings.is_empty() {
                "PASS".to_string()
            } else {
                "FLAG".to_string()
            },
            findings,
        });
    }
    Ok(results)
}

fn summarise(results: &[CheckResult]) -> Summary {
    let passed = results.iter().filter(|r| r.status == "PASS").count();
    let mut counts = (0usize, 0usize, 0usize, 0usize);
    for result in results {
        for f in &result.findings {
            match f.severity.as_str() {
                "critical" => counts.0 += 1,
                "high" => counts.1 += 1,
                "medium" => counts.2 += 1,
                "unknown" => counts.3 += 1,
                _ => {}
            }
        }
    }
    let holds = counts.0 == 0 && counts.1 == 0;
    Summary {
        passed,
        total: results.len(),
        critical: counts.0,
        high: counts.1,
        medium: counts.2,
        unknown: counts.3,
        verdict: if holds {
            "POSTURE HOLDS ON SUPPLIED INVENTORY".to_string()
        } else {
            "FINDINGS TO CLOSE".to_string()
        },
    }
}

const CAVEAT: &str = "Verdict covers only the supplied inventory, exactly as \
    exported. A compromised account's active session is not \
    visible to a posture scan, and neither is anything the \
    export left out.";

fn render_report(results: &[CheckResult], summary: &Summary) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("CI/CD compromise posture check".to_string());
    lines.push("=".repeat(60));
    for result in results {
        lines.push(String::new());
        lines.push(format!("[{}] {}", result.status, result.check));
        if result.findings.is_empty() {
            lines.push("       No finding on the supplied inventory.".to_string());
        }
        for f in &result.findings {
            lines.push(format!("       ({}) {}", f.severity, f.evidence));
        }
    }
    lines.push(String::new());
    lines.push("-".repeat(60));
    lines.push(format!(
        "Score: {} of {} checks passed.",
        summary.passed, summary.total
    ));
    lines.push(format!(
        "Findings: {} critical, {} high, {} medium, {} unknown.",
        summary.critical, summary.high, summary.medium, summary.unknown
    ));
    lines.push(format!("Overall: {}", summary.verdict));
    if summary.verdict == "FINDINGS TO CLOSE" {
        lines.push(
            "Close every critical and high finding, then \
             re-run against a fresh export."
                .to_string(),
        );
    }
    lines.push(CAVEAT.to_string());
    lines.join("\n")
}

fn build_json_report(results: &[CheckResult], summary: &Summary) -> Json {
    let checks_json: Vec<Json> = results
        .iter()
        .map(|r| {
            let findings_json: Vec<Json> = r
                .findings
                .iter()
                .map(|f| {
                    Json::Obj(vec![
                        ("check".to_string(), Json::Str(f.check.clone())),
                        (
                            "severity".to_string(),
                            Json::Str(f.severity.clone()),
                        ),
                        (
                            "evidence".to_string(),
                            Json::Str(f.evidence.clone()),
                        ),
                    ])
                })
                .collect();
            Json::Obj(vec![
                ("check".to_string(), Json::Str(r.check.clone())),
                ("status".to_string(), Json::Str(r.status.clone())),
                ("findings".to_string(), Json::Arr(findings_json)),
            ])
        })
        .collect();
    Json::Obj(vec![
        (
            "tool".to_string(),
            Json::Str("cicd_posture_check".to_string()),
        ),
        ("checks".to_string(), Json::Arr(checks_json)),
        (
            "score".to_string(),
            Json::Obj(vec![
                ("passed".to_string(), Json::Int(summary.passed as i64)),
                ("total".to_string(), Json::Int(summary.total as i64)),
            ]),
        ),
        (
            "finding_counts".to_string(),
            Json::Obj(vec![
                (
                    "critical".to_string(),
                    Json::Int(summary.critical as i64),
                ),
                ("high".to_string(), Json::Int(summary.high as i64)),
                ("medium".to_string(), Json::Int(summary.medium as i64)),
                (
                    "unknown".to_string(),
                    Json::Int(summary.unknown as i64),
                ),
            ]),
        ),
        ("verdict".to_string(), Json::Str(summary.verdict.clone())),
        ("caveat".to_string(), Json::Str(CAVEAT.to_string())),
    ])
}

fn load_inventory(path: &str) -> Result<Val, String> {
    let text = fs::read_to_string(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("[Errno 2] No such file or directory: '{}'", path)
        }
        std::io::ErrorKind::PermissionDenied => {
            format!("[Errno 13] Permission denied: '{}'", path)
        }
        _ => format!("{}", e),
    })?;
    // Python reads with encoding="utf-8"; a byte order mark is not
    // stripped there either, so a BOM fails the parse in both.
    let mut parser = Parser::new(&text);
    let value = parser
        .parse()
        .map_err(|e| e.render(&text))?;
    if !matches!(value, Json::Obj(_)) {
        return Err(
            "Top level of the inventory must be a JSON object.".to_string()
        );
    }
    Ok(Val::Present(value))
}

fn help_text(prog: &str) -> String {
    format!(
        "usage: {prog} [-h] [--inventory INVENTORY] [--json]\n\
         {pad} [inventory_path]\n\
         \n\
         Score a supplied GitHub organisation / CI inventory against the CI/CD \
         compromise path. Local only; the inventory is operator-supplied and \
         nothing is verified live.\n\
         \n\
         positional arguments:\n\
         {sp} inventory_path        Positional alternative to --inventory\n\
         \n\
         options:\n\
         {sp} -h, --help            show this help message and exit\n\
         {sp} --inventory INVENTORY\n\
         {sp}                       Path to the operator-supplied inventory JSON file\n\
         {sp} --json                Print the report as JSON\n",
        prog = prog,
        pad = " ".repeat(prog.len() + 7),
        sp = " "
    )
}

fn run(argv: &[String]) -> u8 {
    let prog = argv
        .first()
        .map(|a| {
            std::path::Path::new(a)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| a.clone())
        })
        .unwrap_or_else(|| "cicd-posture-check".to_string());
    let mut inventory: Option<String> = None;
    let mut positional: Option<String> = None;
    let mut json_output = false;
    let mut i = 1;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "-h" || arg == "--help" {
            print!("{}", help_text(&prog));
            return 0;
        } else if arg == "--inventory" {
            i += 1;
            if i >= argv.len() {
                eprintln!(
                    "usage: {} [-h] [--inventory INVENTORY] [--json] [inventory_path]",
                    prog
                );
                eprintln!(
                    "{}: error: argument --inventory: expected one argument",
                    prog
                );
                return 2;
            }
            inventory = Some(argv[i].clone());
        } else if let Some(v) = arg.strip_prefix("--inventory=") {
            inventory = Some(v.to_string());
        } else if arg == "--json" {
            json_output = true;
        } else if arg.starts_with('-') && arg.len() > 1 {
            eprintln!(
                "usage: {} [-h] [--inventory INVENTORY] [--json] [inventory_path]",
                prog
            );
            eprintln!("{}: error: unrecognized arguments: {}", prog, arg);
            return 2;
        } else if positional.is_none() {
            positional = Some(arg.clone());
        } else {
            eprintln!(
                "usage: {} [-h] [--inventory INVENTORY] [--json] [inventory_path]",
                prog
            );
            eprintln!("{}: error: unrecognized arguments: {}", prog, arg);
            return 2;
        }
        i += 1;
    }

    let path = inventory.or(positional);
    let path = match path {
        Some(p) => p,
        None => {
            eprint!("{}", help_text(&prog));
            eprintln!(
                "\nSupply an inventory file: --inventory path/to/inventory.json"
            );
            return 2;
        }
    };

    let inv = match load_inventory(&path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 2;
        }
    };
    let results = match check_inventory(&inv) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 2;
        }
    };
    let summary = summarise(&results);
    if json_output {
        let mut out = String::new();
        dump_json(&build_json_report(&results, &summary), Some(0), &mut out);
        println!("{}", out);
    } else {
        println!("{}", render_report(&results, &summary));
    }
    if summary.critical > 0 {
        1
    } else {
        0
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = env::args().collect();
    ExitCode::from(run(&argv))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Val {
        let mut parser = Parser::new(text);
        Val::Present(parser.parse().expect("parse"))
    }

    fn base_inventory() -> Val {
        parse(
            r#"{
            "organisation": {"sso_enforced": true,
                "two_factor_required": true, "member_count": 3},
            "members": [
                {"login": "owner1", "role": "owner",
                 "two_factor_enabled": true, "last_active_days": 1,
                 "outside_collaborator": false},
                {"login": "dev1", "role": "member",
                 "two_factor_enabled": true, "last_active_days": 4,
                 "outside_collaborator": false}],
            "tokens": [
                {"type": "fine-grained PAT", "scopes": ["contents:read"],
                 "age_days": 20, "expires": true, "owner": "dev1"}],
            "repos": [
                {"name": "app", "visibility": "private", "production": true,
                 "branch_protection": {"protected": true,
                     "required_reviews": true, "required_review_count": 2,
                     "codeowners_enforced": true,
                     "signed_commits_required": true},
                 "default_workflow_permissions": "read",
                 "actions_policy": "selected",
                 "third_party_actions": [
                     {"uses": "actions/checkout", "pinned_to": "sha"}],
                 "self_hosted_runners": false, "public_repo": false,
                 "environments": [{"name": "production",
                     "required_reviewers": true, "secrets_count": 3}],
                 "secrets": [{"name": "KEY", "last_rotated_days": 30}]}]
            }"#,
        )
    }

    fn result_for<'a>(results: &'a [CheckResult], name: &str) -> &'a CheckResult {
        results.iter().find(|r| r.check == name).expect("check present")
    }

    fn severities(result: &CheckResult) -> Vec<&str> {
        result.findings.iter().map(|f| f.severity.as_str()).collect()
    }

    #[test]
    fn clean_inventory_passes_every_check() {
        let results = check_inventory(&base_inventory()).expect("object");
        let summary = summarise(&results);
        assert_eq!(summary.passed, 8);
        assert_eq!(summary.total, 8);
        assert_eq!(summary.verdict, "POSTURE HOLDS ON SUPPLIED INVENTORY");
    }

    #[test]
    fn empty_inventory_flags_everything_unknown() {
        let results = check_inventory(&parse("{}")).expect("object");
        for result in &results {
            assert_eq!(result.status, "FLAG");
            assert!(severities(result).contains(&"unknown"));
        }
        assert_eq!(summarise(&results).passed, 0);
    }

    #[test]
    fn non_object_inventory_rejected() {
        assert!(check_inventory(&parse("[1, 2, 3]")).is_err());
    }

    #[test]
    fn owner_without_2fa_is_high_when_org_requires_it() {
        let mut inv = base_inventory();
        // members[0].two_factor_enabled = false
        if let Val::Present(Json::Obj(top)) = &mut inv {
            for (k, v) in top.iter_mut() {
                if k == "members" {
                    if let Json::Arr(members) = v {
                        if let Json::Obj(m0) = &mut members[0] {
                            for (mk, mv) in m0.iter_mut() {
                                if mk == "two_factor_enabled" {
                                    *mv = Json::Bool(false);
                                }
                            }
                        }
                    }
                }
            }
        }
        let results = check_inventory(&inv).expect("object");
        let result = result_for(&results, "Single-account blast radius");
        assert_eq!(result.status, "FLAG");
        assert!(severities(result).contains(&"high"));
    }

    #[test]
    fn stale_member_at_91_days_is_high_and_90_passes() {
        let inv91 = parse(
            r#"{"members": [{"login": "dev1", "role": "member",
                "last_active_days": 91}]}"#,
        );
        let results = check_inventory(&inv91).expect("object");
        assert_eq!(
            severities(result_for(&results, "Stale access")),
            vec!["high"]
        );
        let inv90 = parse(
            r#"{"members": [{"login": "dev1", "role": "member",
                "last_active_days": 90}]}"#,
        );
        let results = check_inventory(&inv90).expect("object");
        assert_eq!(result_for(&results, "Stale access").status, "PASS");
    }

    #[test]
    fn parser_round_trip_matches_python_dump_shape() {
        let value = parse(r#"{"a": [1, 2.5, "x"], "b": {"c": true}}"#);
        let mut out = String::new();
        dump_json(value.as_json().unwrap(), Some(0), &mut out);
        let expected = "{\n  \"a\": [\n    1,\n    2.5,\n    \"x\"\n  ],\n  \"b\": {\n    \"c\": true\n  }\n}";
        assert_eq!(out, expected);
    }
}
