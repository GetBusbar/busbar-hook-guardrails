// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Deterministic, linear-time JSON Schema validator (Draft 2020-12 / Draft-07 core subset).
//!
//! Replaces `jsonschema` + backtracking `fancy-regex` with a small, self-contained validator backed by
//! `regex_automata::meta::Regex` (bounded NFA size and hybrid cache). Remote `$ref` targets are rejected at
//! compile time; local JSON Pointer fragments (`#...`) are resolved against the root schema document with an
//! explicit depth cap.

use std::collections::{BTreeMap, HashMap};

use regex_automata::meta::Regex;
use serde_json::Value;

/// Maximum schema / validation nesting depth.
const MAX_DEPTH: usize = 64;
/// Maximum compiled NFA bytes per schema regex (`pattern` / `patternProperties`).
const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Maximum recursive validation / equality steps per `Schema::validate` call.
const MAX_WORK: usize = 10_000;
/// Maximum pairwise comparisons for `uniqueItems` per `Schema::validate` call.
const MAX_UNIQUE_PAIRS: usize = 10_000;
/// Maximum string bytes scanned (lengths counted, regexes matched) per `Schema::validate` call. A schema can
/// revisit one long string through `$ref` within `MAX_WORK`, and the deadline cannot interrupt a validation.
const MAX_SCAN_BYTES: usize = 64 << 20;

/// Returned when validation hits the depth, step, `uniqueItems` comparison, or string scan budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BudgetExhausted;

struct WorkBudget {
    steps: usize,
    unique_pairs: usize,
    scan_bytes: usize,
}

impl WorkBudget {
    fn new() -> Self {
        Self {
            steps: MAX_WORK,
            unique_pairs: MAX_UNIQUE_PAIRS,
            scan_bytes: MAX_SCAN_BYTES,
        }
    }

    fn tick(&mut self) -> Result<(), BudgetExhausted> {
        if self.steps == 0 {
            return Err(BudgetExhausted);
        }
        self.steps -= 1;
        Ok(())
    }

    fn tick_unique_pair(&mut self) -> Result<(), BudgetExhausted> {
        if self.unique_pairs == 0 {
            return Err(BudgetExhausted);
        }
        self.unique_pairs -= 1;
        self.tick()
    }

    /// Charge one scan over `len` string bytes, before it runs. Steps are not charged: one large string is
    /// ordinary traffic.
    fn charge_scan(&mut self, len: usize) -> Result<(), BudgetExhausted> {
        self.scan_bytes = self.scan_bytes.checked_sub(len).ok_or(BudgetExhausted)?;
        Ok(())
    }
}

/// Exact integer or finite floating-point JSON number so 64-bit integers never lose precision via `f64`.
#[derive(Clone, Copy, Debug)]
enum SchemaNum {
    Int(i128),
    Float(f64),
}

#[derive(Clone, Copy, Debug)]
struct Decimal {
    mantissa: u128,
    exp: i32,
}

fn parse_decimal_str(s: &str) -> Option<Decimal> {
    let s = s.trim();
    let s = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    let (mantissa_str, exp_part) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i32>().ok()?),
        None => (s, 0),
    };
    let (int_part, frac_part) = match mantissa_str.find('.') {
        Some(i) => (&mantissa_str[..i], &mantissa_str[i + 1..]),
        None => (mantissa_str, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let frac_len = i32::try_from(frac_part.len()).ok()?;
    let mut exp = exp_part.checked_sub(frac_len)?;
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let trimmed_start = digits.trim_start_matches('0');
    let trimmed = trimmed_start.trim_end_matches('0');
    if trimmed.is_empty() {
        return Some(Decimal {
            mantissa: 0,
            exp: 0,
        });
    }
    let trailing_zeros = i32::try_from(trimmed_start.len() - trimmed.len()).ok()?;
    exp = exp.checked_add(trailing_zeros)?;
    let mantissa = trimmed.parse::<u128>().ok()?;
    Some(Decimal { mantissa, exp })
}

fn mul_mod(mut a: u128, mut b: u128, m: u128) -> u128 {
    if m == 0 {
        return 0;
    }
    a %= m;
    b %= m;
    let mut res = 0u128;
    while b > 0 {
        if b & 1 == 1 {
            res = match res.checked_add(a) {
                Some(s) if s < m => s,
                Some(s) => s - m,
                None => res - (m - a),
            };
        }
        b >>= 1;
        if b > 0 {
            a = match a.checked_add(a) {
                Some(s) if s < m => s,
                Some(s) => s - m,
                None => a - (m - a),
            };
        }
    }
    res
}

fn pow10_mod(mut exp: u32, m: u128) -> u128 {
    let mut base = 10u128 % m;
    let mut res = 1u128 % m;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod(res, base, m);
        }
        exp >>= 1;
        if exp > 0 {
            base = mul_mod(base, base, m);
        }
    }
    res
}

fn is_decimal_multiple_of(num: Decimal, div: Decimal) -> bool {
    if div.mantissa == 0 {
        return false;
    }
    if num.mantissa == 0 {
        return true;
    }
    if num.exp < div.exp {
        return false;
    }
    let diff = (num.exp - div.exp) as u32;
    mul_mod(num.mantissa, pow10_mod(diff, div.mantissa), div.mantissa) == 0
}

fn parse_num(n: &serde_json::Number) -> Option<SchemaNum> {
    if let Some(i) = n.as_i64() {
        Some(SchemaNum::Int(i128::from(i)))
    } else if let Some(u) = n.as_u64() {
        Some(SchemaNum::Int(i128::from(u)))
    } else {
        n.as_f64().filter(|f| f.is_finite()).map(SchemaNum::Float)
    }
}

fn as_schema_num(v: &Value, kw: &str) -> Result<SchemaNum, String> {
    v.as_number()
        .and_then(parse_num)
        .ok_or_else(|| format!("{kw} must be a finite number"))
}

/// Exact comparison between two `SchemaNum` values (`i128` vs `i128`, `f64` vs `f64`, or `i128` vs `f64`).
fn cmp_num(a: SchemaNum, b: SchemaNum) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    // Exact IEEE-754 f64 representations of -2^127 and +2^127.
    const MIN_I128_F64: f64 = -170141183460469231731687303715884105728.0;
    const MAX_I128_PLUS1_F64: f64 = 170141183460469231731687303715884105728.0;

    match (a, b) {
        (SchemaNum::Int(x), SchemaNum::Int(y)) => Some(x.cmp(&y)),
        (SchemaNum::Float(x), SchemaNum::Float(y)) => x.partial_cmp(&y),
        (SchemaNum::Int(x), SchemaNum::Float(y)) => {
            if y.is_nan() {
                return None;
            }
            if y < MIN_I128_F64 {
                return Some(Ordering::Greater);
            }
            if y >= MAX_I128_PLUS1_F64 {
                return Some(Ordering::Less);
            }
            let t = y.trunc();
            let yi = t as i128;
            match x.cmp(&yi) {
                Ordering::Equal => {
                    if y > t {
                        Some(Ordering::Less)
                    } else if y < t {
                        Some(Ordering::Greater)
                    } else {
                        Some(Ordering::Equal)
                    }
                }
                ord => Some(ord),
            }
        }
        (SchemaNum::Float(x), SchemaNum::Int(y)) => {
            cmp_num(SchemaNum::Int(y), SchemaNum::Float(x)).map(Ordering::reverse)
        }
    }
}

fn is_supported_keyword(k: &str) -> bool {
    matches!(
        k,
        // Implemented assertion & applicator keywords:
        "$ref"
            | "type"
            | "enum"
            | "const"
            | "required"
            | "properties"
            | "patternProperties"
            | "additionalProperties"
            | "minProperties"
            | "maxProperties"
            | "propertyNames"
            | "dependentRequired"
            | "prefixItems"
            | "items"
            | "additionalItems"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "contains"
            | "minContains"
            | "maxContains"
            | "minLength"
            | "maxLength"
            | "pattern"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "multipleOf"
            | "allOf"
            | "anyOf"
            | "oneOf"
            | "not"
            | "if"
            | "then"
            | "else"
            // Non-asserting metadata / annotation / definitions keywords:
            | "$schema"
            | "$id"
            | "$defs"
            | "definitions"
            | "title"
            | "description"
            | "default"
            | "examples"
            | "$comment"
            | "readOnly"
            | "writeOnly"
            | "deprecated"
    ) || k.starts_with("x-")
}

/// A compiled JSON Schema.
pub(crate) struct Schema {
    nodes: Vec<Node>,
    root: usize,
}

enum Node {
    Bool(bool),
    Obj(Box<ObjSchema>),
}

#[derive(Default)]
struct ObjSchema {
    ref_target: Option<usize>,
    types: Option<u8>,
    enum_vals: Option<Vec<Value>>,
    const_val: Option<Value>,
    required: Vec<String>,
    properties: BTreeMap<String, usize>,
    pattern_properties: Vec<(Regex, usize)>,
    additional_properties: Option<usize>,
    min_properties: Option<usize>,
    max_properties: Option<usize>,
    property_names: Option<usize>,
    dependent_required: Vec<(String, Vec<String>)>,
    prefix_items: Vec<usize>,
    items: Option<usize>,
    tuple_items: Option<Vec<usize>>,
    additional_items: Option<usize>,
    min_items: Option<usize>,
    max_items: Option<usize>,
    unique_items: bool,
    contains: Option<usize>,
    min_contains: Option<usize>,
    max_contains: Option<usize>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    pattern: Option<Regex>,
    minimum: Option<SchemaNum>,
    maximum: Option<SchemaNum>,
    exclusive_minimum: Option<SchemaNum>,
    exclusive_maximum: Option<SchemaNum>,
    multiple_of: Option<(SchemaNum, Option<Decimal>)>,
    all_of: Vec<usize>,
    any_of: Option<Vec<usize>>,
    one_of: Option<Vec<usize>>,
    not: Option<usize>,
    if_schema: Option<usize>,
    then_schema: Option<usize>,
    else_schema: Option<usize>,
}

const T_NULL: u8 = 1 << 0;
const T_BOOL: u8 = 1 << 1;
const T_INT: u8 = 1 << 2;
const T_NUM: u8 = 1 << 3;
const T_STR: u8 = 1 << 4;
const T_ARR: u8 = 1 << 5;
const T_OBJ: u8 = 1 << 6;

fn type_bit(name: &str) -> Result<u8, String> {
    match name {
        "null" => Ok(T_NULL),
        "boolean" => Ok(T_BOOL),
        "integer" => Ok(T_INT),
        "number" => Ok(T_NUM),
        "string" => Ok(T_STR),
        "array" => Ok(T_ARR),
        "object" => Ok(T_OBJ),
        other => Err(format!("unknown schema type {other:?}")),
    }
}

/// ECMA-262 `\s` (WhiteSpace and LineTerminator): unlike Rust's, U+FEFF is in it and U+0085 is not.
const ECMA_SPACE: &str = concat!(
    r"[\t\n\x0B\x0C\r\x20\x{A0}\x{1680}\x{2000}-\x{200A}",
    r"\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]"
);
/// ECMA-262 `\S`.
const ECMA_NOT_SPACE: &str = concat!(
    r"[^\t\n\x0B\x0C\r\x20\x{A0}\x{1680}\x{2000}-\x{200A}",
    r"\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]"
);
/// ECMA-262 `.` without the `s` flag: every character but the four line terminators.
const ECMA_DOT: &str = r"[^\n\r\x{2028}\x{2029}]";

/// The class an ECMA-262 class escape (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`) stands for, given its letter.
fn ecma_class_escape(c: char) -> Option<&'static str> {
    match c {
        'd' => Some("[0-9]"),
        'D' => Some("[^0-9]"),
        'w' => Some("[0-9A-Za-z_]"),
        'W' => Some("[^0-9A-Za-z_]"),
        's' => Some(ECMA_SPACE),
        'S' => Some(ECMA_NOT_SPACE),
        _ => None,
    }
}

/// The index past the escape whose backslash is at `i` (`\n`, `\x41`, `\u0041`, `\x{41}`, `\p{L}`).
fn escape_end(chars: &[char], i: usize) -> usize {
    let operand = match chars.get(i + 1) {
        Some('p' | 'P') => 1,
        Some('x') => 2,
        Some('u') => 4,
        _ => 0,
    };
    let end = if operand > 0 && chars.get(i + 2) == Some(&'{') {
        chars[i + 2..]
            .iter()
            .position(|&c| c == '}')
            .map_or(chars.len(), |k| i + 3 + k)
    } else {
        i + 2 + operand
    };
    end.min(chars.len())
}

/// One atom of a character class at `chars[i]`: its translation, whether it is a set of characters (which cannot
/// end a range), and the index past it.
fn class_atom(chars: &[char], i: usize) -> (String, bool, usize) {
    let c = chars[i];
    if c != '\\' {
        // Literals to ECMA-262 that `regex-syntax` reads as a nested class or as `&&`, `--` and `~~` set operators.
        let special = matches!(c, '&' | '~' | '-' | '[' | ']' | '^');
        let text = if special {
            format!("\\{c}")
        } else {
            String::from(c)
        };
        return (text, false, i + 1);
    }
    let letter = chars.get(i + 1).copied();
    if let Some(class) = letter.and_then(ecma_class_escape) {
        return (class.to_owned(), true, i + 2);
    }
    let end = escape_end(chars, i);
    let text = chars[i..end].iter().collect();
    (text, matches!(letter, Some('p' | 'P')), end)
}

/// Translate the character class whose `[` is at `open`; returns the index past its `]`. An unclosed class is
/// left unclosed, for the regex compiler to refuse.
fn translate_class(chars: &[char], open: usize, out: &mut String) -> usize {
    out.push('[');
    let mut i = open + 1;
    if chars.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    let first = i;
    while i < chars.len() {
        // A `]` in first position is a literal, as `regex-syntax` reads it.
        if chars[i] == ']' && i > first {
            out.push(']');
            return i + 1;
        }
        let (low, low_is_set, next) = class_atom(chars, i);
        out.push_str(&low);
        i = next;
        // `a-b` is a range, unless either side is a set: then the hyphen is a literal (ECMA-262 Annex B).
        if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|&c| c != ']') {
            let (high, high_is_set, next) = class_atom(chars, i + 1);
            out.push_str(if low_is_set || high_is_set {
                r"\-"
            } else {
                "-"
            });
            out.push_str(&high);
            i = next;
        }
    }
    i
}

/// Read the inline flags of the group whose `(` is at `open` (`(?s)`, `(?i-s:`): whether they turn the `s`
/// (dotall) flag on or off, if they name it, and the index of the `)` or `:` that ends them. `None` when the
/// group has no flags (`(a)`, `(?P<n>a)`).
fn inline_dotall(chars: &[char], open: usize) -> Option<(Option<bool>, usize)> {
    if chars.get(open + 1) != Some(&'?') {
        return None;
    }
    let mut on = true;
    let mut dotall = None;
    for (i, &c) in chars.iter().enumerate().skip(open + 2) {
        match c {
            ')' | ':' => return Some((dotall, i)),
            '-' => on = false,
            's' => dotall = Some(on),
            c if c.is_ascii_alphabetic() => {}
            _ => return None,
        }
    }
    None
}

/// Translate an ECMA-262 pattern for `regex_automata`: class escapes (`\d`, `\w`, `\s` and their negations),
/// `\b`, `\B` and `.` get their ECMA-262 meaning, and characters that are literals in an ECMA-262 class stay
/// literals. A `.` under an inline `s` flag matches every character, so it is kept.
fn translate_ecma_regex(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len() + 16);
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0usize;
    let mut dotall = false;
    // The `s` flag to restore at the end of each open group.
    let mut groups: Vec<bool> = Vec::new();
    while i < chars.len() {
        match (chars[i], chars.get(i + 1)) {
            ('\\', Some(&next)) => {
                match next {
                    'b' => out.push_str(r"(?-u:\b)"),
                    'B' => out.push_str(r"(?-u:\B)"),
                    _ => match ecma_class_escape(next) {
                        Some(class) => out.push_str(class),
                        None => out.extend(['\\', next]),
                    },
                }
                i += 2;
            }
            ('[', _) => i = translate_class(&chars, i, &mut out),
            ('(', _) => {
                let flags = inline_dotall(&chars, i);
                let end = flags.map_or(i, |(_, end)| end);
                // `(?s)` opens no group: it sets the flag for the rest of the enclosing one.
                if chars[end] != ')' {
                    groups.push(dotall);
                }
                if let Some((Some(on), _)) = flags {
                    dotall = on;
                }
                out.extend(&chars[i..=end]);
                i = end + 1;
            }
            (')', _) => {
                dotall = groups.pop().unwrap_or(dotall);
                out.push(')');
                i += 1;
            }
            ('.', _) => {
                out.push_str(if dotall { "." } else { ECMA_DOT });
                i += 1;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn compile_regex(pat: &str) -> Result<Regex, String> {
    let translated = translate_ecma_regex(pat);
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
                .hybrid_cache_capacity(REGEX_SIZE_LIMIT),
        )
        .build(&translated)
        .map_err(|e| format!("invalid regex pattern {pat:?}: {e}"))
}

fn as_usize(v: &Value, kw: &str) -> Result<usize, String> {
    if let Some(u) = v.as_u64() {
        return usize::try_from(u).map_err(|_| format!("{kw} is out of range"));
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= usize::MAX as f64 {
            return Ok(f as usize);
        }
    }
    Err(format!("{kw} must be a non-negative integer"))
}

/// Percent-decode a complete URI fragment before splitting it into JSON Pointer tokens.
fn percent_decode_fragment(frag: &str) -> Result<String, String> {
    let b = frag.as_bytes();
    let mut raw = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            let digit = |at: usize| b.get(at).copied().and_then(hex_nibble);
            let (Some(hi), Some(lo)) = (digit(i + 1), digit(i + 2)) else {
                return Err(format!("invalid percent escape in $ref fragment {frag:?}"));
            };
            raw.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        raw.push(b[i]);
        i += 1;
    }
    String::from_utf8(raw).map_err(|_| format!("invalid UTF-8 in $ref fragment {frag:?}"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_pointer<'a>(root: &'a Value, ptr: &str) -> Result<&'a Value, String> {
    let Some(frag) = ptr.strip_prefix('#') else {
        return Err(format!("remote reference {ptr:?} is not allowed"));
    };
    if frag.is_empty() {
        return Ok(root);
    }
    let decoded = percent_decode_fragment(frag)?;
    let Some(rest) = decoded.strip_prefix('/') else {
        return Err(format!("unsupported $ref anchor {ptr:?}"));
    };
    let mut cur = root;
    for seg in rest.split('/') {
        if seg.split('~').skip(1).any(|s| !s.starts_with(['0', '1'])) {
            return Err(format!("invalid JSON Pointer escape in $ref {ptr:?}"));
        }
        let key = seg.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(m) => m
                .get(&key)
                .ok_or_else(|| format!("unresolved $ref {ptr:?}"))?,
            Value::Array(a) => {
                if key.starts_with('+') || (key.len() > 1 && key.starts_with('0')) {
                    return Err(format!("invalid array index in $ref {ptr:?}"));
                }
                let idx: usize = key
                    .parse()
                    .map_err(|_| format!("unresolved $ref {ptr:?}"))?;
                a.get(idx)
                    .ok_or_else(|| format!("unresolved $ref {ptr:?}"))?
            }
            _ => return Err(format!("unresolved $ref {ptr:?}")),
        };
    }
    Ok(cur)
}

/// Reject any non-local `$ref` / `$dynamicRef` / `$recursiveRef` in schema-bearing positions.
pub(crate) fn check_refs(v: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("schema nested too deeply".to_owned());
    }
    let Value::Object(m) = v else {
        return Ok(());
    };
    for (k, x) in m {
        match k.as_str() {
            "$ref" => {
                let s = x
                    .as_str()
                    .ok_or_else(|| "$ref must be a string".to_owned())?;
                if !s.trim_start().starts_with('#') {
                    return Err(format!("remote reference {s:?} is not allowed"));
                }
            }
            "$dynamicRef" | "$recursiveRef" => {
                let s = x.as_str().ok_or_else(|| format!("{k} must be a string"))?;
                if !s.trim_start().starts_with('#') {
                    return Err(format!("remote reference {s:?} is not allowed"));
                }
                return Err(format!("{k} is not supported"));
            }
            "not"
            | "if"
            | "then"
            | "else"
            | "additionalProperties"
            | "additionalItems"
            | "unevaluatedProperties"
            | "unevaluatedItems"
            | "contains"
            | "propertyNames"
            | "contentSchema" => {
                check_refs(x, depth + 1)?;
            }
            "items" => match x {
                Value::Array(arr) => {
                    for sub in arr {
                        check_refs(sub, depth + 1)?;
                    }
                }
                _ => check_refs(x, depth + 1)?,
            },
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                if let Some(arr) = x.as_array() {
                    for sub in arr {
                        check_refs(sub, depth + 1)?;
                    }
                }
            }
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                if let Some(map) = x.as_object() {
                    for sub in map.values() {
                        check_refs(sub, depth + 1)?;
                    }
                }
            }
            "dependencies" => {
                if let Some(map) = x.as_object() {
                    for sub in map.values() {
                        if sub.is_object() || sub.is_boolean() {
                            check_refs(sub, depth + 1)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

struct Compiler<'a> {
    root: &'a Value,
    nodes: Vec<Node>,
    refs: HashMap<String, usize>,
    ignore_ref_siblings: bool,
}

impl<'a> Compiler<'a> {
    fn compile_ref(&mut self, ptr: &str, depth: usize) -> Result<usize, String> {
        if let Some(&idx) = self.refs.get(ptr) {
            return Ok(idx);
        }
        let target = resolve_pointer(self.root, ptr)?;
        let idx = self.nodes.len();
        self.nodes.push(Node::Bool(true));
        self.refs.insert(ptr.to_owned(), idx);
        let node = self.compile_node(target, depth + 1)?;
        self.nodes[idx] = node;
        Ok(idx)
    }

    fn push(&mut self, v: &'a Value, depth: usize) -> Result<usize, String> {
        let node = self.compile_node(v, depth + 1)?;
        let idx = self.nodes.len();
        self.nodes.push(node);
        Ok(idx)
    }

    fn compile_node(&mut self, v: &'a Value, depth: usize) -> Result<Node, String> {
        if depth > MAX_DEPTH {
            return Err("schema nested too deeply".to_owned());
        }
        match v {
            Value::Bool(b) => Ok(Node::Bool(*b)),
            Value::Object(m) => {
                if !std::ptr::eq(v, self.root) && m.contains_key("$id") {
                    return Err("nested $id schema resources are not supported".to_owned());
                }
                if self.ignore_ref_siblings {
                    if let Some(r) = m.get("$ref") {
                        let ptr = r
                            .as_str()
                            .ok_or_else(|| "$ref must be a string".to_owned())?;
                        let o = ObjSchema {
                            ref_target: Some(self.compile_ref(ptr, depth)?),
                            ..Default::default()
                        };
                        return Ok(Node::Obj(Box::new(o)));
                    }
                }
                for k in m.keys() {
                    if !is_supported_keyword(k) {
                        return Err(format!("unsupported JSON Schema keyword {k:?}"));
                    }
                }
                if (m.contains_key("then") || m.contains_key("else")) && !m.contains_key("if") {
                    return Err("then/else requires if".to_owned());
                }
                if (m.contains_key("minContains") || m.contains_key("maxContains"))
                    && !m.contains_key("contains")
                {
                    return Err("minContains/maxContains requires contains".to_owned());
                }
                if m.contains_key("additionalItems")
                    && !matches!(m.get("items"), Some(Value::Array(_)))
                {
                    return Err("additionalItems requires array-form items".to_owned());
                }
                if m.contains_key("prefixItems") {
                    if self.ignore_ref_siblings {
                        return Err("prefixItems is not a keyword of this legacy draft".to_owned());
                    }
                    if matches!(m.get("items"), Some(Value::Array(_))) {
                        return Err(
                            "prefixItems cannot be combined with array-form items".to_owned()
                        );
                    }
                }
                let mut o = ObjSchema::default();
                if let Some(r) = m.get("$ref") {
                    let ptr = r
                        .as_str()
                        .ok_or_else(|| "$ref must be a string".to_owned())?;
                    o.ref_target = Some(self.compile_ref(ptr, depth)?);
                    if self.ignore_ref_siblings {
                        return Ok(Node::Obj(Box::new(o)));
                    }
                }
                if let Some(t) = m.get("type") {
                    o.types = Some(match t {
                        Value::String(s) => type_bit(s)?,
                        Value::Array(arr) if !arr.is_empty() => {
                            let mut mask = 0u8;
                            for item in arr {
                                let s = item.as_str().ok_or_else(|| {
                                    "type array elements must be strings".to_owned()
                                })?;
                                mask |= type_bit(s)?;
                            }
                            mask
                        }
                        _ => {
                            return Err(
                                "type must be a string or non-empty array of strings".to_owned()
                            )
                        }
                    });
                }
                if let Some(e) = m.get("enum") {
                    let arr = e
                        .as_array()
                        .ok_or_else(|| "enum must be an array".to_owned())?;
                    o.enum_vals = Some(arr.clone());
                }
                if let Some(c) = m.get("const") {
                    o.const_val = Some(c.clone());
                }
                if let Some(req) = m.get("required") {
                    let arr = req
                        .as_array()
                        .ok_or_else(|| "required must be an array of strings".to_owned())?;
                    for item in arr {
                        let s = item
                            .as_str()
                            .ok_or_else(|| "required entries must be strings".to_owned())?;
                        o.required.push(s.to_owned());
                    }
                }
                if let Some(props) = m.get("properties") {
                    let map = props
                        .as_object()
                        .ok_or_else(|| "properties must be an object".to_owned())?;
                    for (k, sub) in map {
                        let idx = self.push(sub, depth)?;
                        o.properties.insert(k.clone(), idx);
                    }
                }
                if let Some(pprops) = m.get("patternProperties") {
                    let map = pprops
                        .as_object()
                        .ok_or_else(|| "patternProperties must be an object".to_owned())?;
                    for (pat, sub) in map {
                        let re = compile_regex(pat)?;
                        let idx = self.push(sub, depth)?;
                        o.pattern_properties.push((re, idx));
                    }
                }
                if let Some(ap) = m.get("additionalProperties") {
                    o.additional_properties = Some(self.push(ap, depth)?);
                }
                if let Some(n) = m.get("minProperties") {
                    o.min_properties = Some(as_usize(n, "minProperties")?);
                }
                if let Some(n) = m.get("maxProperties") {
                    o.max_properties = Some(as_usize(n, "maxProperties")?);
                }
                if let Some(pn) = m.get("propertyNames") {
                    o.property_names = Some(self.push(pn, depth)?);
                }
                if let Some(dr) = m.get("dependentRequired") {
                    let map = dr
                        .as_object()
                        .ok_or_else(|| "dependentRequired must be an object".to_owned())?;
                    for (k, v) in map {
                        let arr = v.as_array().ok_or_else(|| {
                            "dependentRequired values must be arrays of strings".to_owned()
                        })?;
                        let mut reqs = Vec::with_capacity(arr.len());
                        for item in arr {
                            let s = item.as_str().ok_or_else(|| {
                                "dependentRequired entries must be strings".to_owned()
                            })?;
                            reqs.push(s.to_owned());
                        }
                        o.dependent_required.push((k.clone(), reqs));
                    }
                }
                if let Some(pi) = m.get("prefixItems") {
                    let arr = pi
                        .as_array()
                        .ok_or_else(|| "prefixItems must be an array".to_owned())?;
                    for sub in arr {
                        o.prefix_items.push(self.push(sub, depth)?);
                    }
                }
                if let Some(items) = m.get("items") {
                    match items {
                        Value::Array(arr) => {
                            let mut list = Vec::with_capacity(arr.len());
                            for sub in arr {
                                list.push(self.push(sub, depth)?);
                            }
                            o.tuple_items = Some(list);
                        }
                        _ => {
                            o.items = Some(self.push(items, depth)?);
                        }
                    }
                }
                if let Some(ai) = m.get("additionalItems") {
                    o.additional_items = Some(self.push(ai, depth)?);
                }
                if let Some(n) = m.get("minItems") {
                    o.min_items = Some(as_usize(n, "minItems")?);
                }
                if let Some(n) = m.get("maxItems") {
                    o.max_items = Some(as_usize(n, "maxItems")?);
                }
                if let Some(u) = m.get("uniqueItems") {
                    o.unique_items = u
                        .as_bool()
                        .ok_or_else(|| "uniqueItems must be a boolean".to_owned())?;
                }
                if let Some(c) = m.get("contains") {
                    o.contains = Some(self.push(c, depth)?);
                }
                if let Some(n) = m.get("minContains") {
                    o.min_contains = Some(as_usize(n, "minContains")?);
                }
                if let Some(n) = m.get("maxContains") {
                    o.max_contains = Some(as_usize(n, "maxContains")?);
                }
                if let Some(n) = m.get("minLength") {
                    o.min_length = Some(as_usize(n, "minLength")?);
                }
                if let Some(n) = m.get("maxLength") {
                    o.max_length = Some(as_usize(n, "maxLength")?);
                }
                if let Some(p) = m.get("pattern") {
                    let s = p
                        .as_str()
                        .ok_or_else(|| "pattern must be a string".to_owned())?;
                    o.pattern = Some(compile_regex(s)?);
                }
                if let Some(n) = m.get("minimum") {
                    o.minimum = Some(as_schema_num(n, "minimum")?);
                }
                if let Some(n) = m.get("maximum") {
                    o.maximum = Some(as_schema_num(n, "maximum")?);
                }
                if let Some(n) = m.get("exclusiveMinimum") {
                    o.exclusive_minimum = Some(as_schema_num(n, "exclusiveMinimum")?);
                }
                if let Some(n) = m.get("exclusiveMaximum") {
                    o.exclusive_maximum = Some(as_schema_num(n, "exclusiveMaximum")?);
                }
                if let Some(n) = m.get("multipleOf") {
                    let d = as_schema_num(n, "multipleOf")?;
                    let positive = match d {
                        SchemaNum::Int(i) => i > 0,
                        SchemaNum::Float(f) => f > 0.0,
                    };
                    if !positive {
                        return Err("multipleOf must be strictly positive".to_owned());
                    }
                    let dec = n
                        .as_number()
                        .and_then(|num| parse_decimal_str(&num.to_string()));
                    o.multiple_of = Some((d, dec));
                }
                if let Some(all) = m.get("allOf") {
                    let arr = all
                        .as_array()
                        .ok_or_else(|| "allOf must be an array".to_owned())?;
                    for sub in arr {
                        o.all_of.push(self.push(sub, depth)?);
                    }
                }
                if let Some(any) = m.get("anyOf") {
                    let arr = any
                        .as_array()
                        .ok_or_else(|| "anyOf must be an array".to_owned())?;
                    let mut list = Vec::with_capacity(arr.len());
                    for sub in arr {
                        list.push(self.push(sub, depth)?);
                    }
                    o.any_of = Some(list);
                }
                if let Some(one) = m.get("oneOf") {
                    let arr = one
                        .as_array()
                        .ok_or_else(|| "oneOf must be an array".to_owned())?;
                    let mut list = Vec::with_capacity(arr.len());
                    for sub in arr {
                        list.push(self.push(sub, depth)?);
                    }
                    o.one_of = Some(list);
                }
                if let Some(not) = m.get("not") {
                    o.not = Some(self.push(not, depth)?);
                }
                if let Some(if_s) = m.get("if") {
                    o.if_schema = Some(self.push(if_s, depth)?);
                    if let Some(then_s) = m.get("then") {
                        o.then_schema = Some(self.push(then_s, depth)?);
                    }
                    if let Some(else_s) = m.get("else") {
                        o.else_schema = Some(self.push(else_s, depth)?);
                    }
                }
                Ok(Node::Obj(Box::new(o)))
            }
            _ => Err("schema must be an object or boolean".to_owned()),
        }
    }
}

fn is_legacy_draft(root: &Value) -> Result<bool, String> {
    let Some(s) = root.as_object().and_then(|m| m.get("$schema")) else {
        return Ok(false);
    };
    let uri = s
        .as_str()
        .ok_or_else(|| "$schema must be a string".to_owned())?;
    Ok(uri.contains("draft-07")
        || uri.contains("draft-06")
        || uri.contains("draft-04")
        || uri.contains("draft-03"))
}

impl Schema {
    /// Compile a JSON Schema value, rejecting remote references and invalid keywords.
    pub(crate) fn compile(root: &Value) -> Result<Schema, String> {
        if !root.is_object() && !root.is_boolean() {
            return Err("schema must be an object or boolean".to_owned());
        }
        let ignore_ref_siblings = is_legacy_draft(root)?;
        check_refs(root, 0)?;
        let mut compiler = Compiler {
            root,
            nodes: Vec::new(),
            refs: HashMap::new(),
            ignore_ref_siblings,
        };
        let root_idx = compiler.compile_ref("#", 0)?;
        Ok(Schema {
            nodes: compiler.nodes,
            root: root_idx,
        })
    }

    /// Validate `instance` against this schema within strict depth and work budgets.
    pub(crate) fn validate(&self, instance: &Value) -> Result<bool, BudgetExhausted> {
        let mut budget = WorkBudget::new();
        self.valid_node(self.root, instance, 0, &mut budget)
    }

    /// Whether the schema is for a JSON value that is not a string: its `type`, or that of the definition it refers to,
    /// leaves strings out, or it has no `type` but limits an object or an array.
    pub(crate) fn describes_json(&self) -> bool {
        let mut idx = self.root;
        for _ in 0..MAX_DEPTH {
            let Node::Obj(o) = &self.nodes[idx] else {
                return false;
            };
            if let Some(types) = o.types {
                return types & T_STR == 0;
            }
            if !o.required.is_empty()
                || !o.properties.is_empty()
                || !o.pattern_properties.is_empty()
                || o.additional_properties.is_some()
                || o.min_properties.is_some()
                || o.items.is_some()
                || o.tuple_items.is_some()
                || !o.prefix_items.is_empty()
                || o.min_items.is_some()
            {
                return true;
            }
            let Some(target) = o.ref_target else {
                return false;
            };
            idx = target;
        }
        false
    }

    #[cfg(test)]
    pub(crate) fn is_valid(&self, instance: &Value) -> bool {
        self.validate(instance).unwrap_or(false)
    }

    fn valid_node(
        &self,
        idx: usize,
        v: &Value,
        depth: usize,
        budget: &mut WorkBudget,
    ) -> Result<bool, BudgetExhausted> {
        budget.tick()?;
        if depth > MAX_DEPTH {
            return Err(BudgetExhausted);
        }
        match &self.nodes[idx] {
            Node::Bool(b) => Ok(*b),
            Node::Obj(o) => self.valid_obj(o, v, depth, budget),
        }
    }

    fn valid_obj(
        &self,
        o: &ObjSchema,
        v: &Value,
        depth: usize,
        budget: &mut WorkBudget,
    ) -> Result<bool, BudgetExhausted> {
        use std::cmp::Ordering;
        if let Some(target) = o.ref_target {
            if !self.valid_node(target, v, depth + 1, budget)? {
                return Ok(false);
            }
        }
        if let Some(mask) = o.types {
            if !matches_type(v, mask) {
                return Ok(false);
            }
        }
        if let Some(c) = &o.const_val {
            if !json_eq(v, c, budget)? {
                return Ok(false);
            }
        }
        if let Some(list) = &o.enum_vals {
            let mut matched = false;
            for e in list {
                if json_eq(v, e, budget)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        match v {
            Value::Object(map) => {
                if let Some(min) = o.min_properties {
                    if map.len() < min {
                        return Ok(false);
                    }
                }
                if let Some(max) = o.max_properties {
                    if map.len() > max {
                        return Ok(false);
                    }
                }
                for req in &o.required {
                    if !map.contains_key(req) {
                        return Ok(false);
                    }
                }
                for (key, reqs) in &o.dependent_required {
                    if map.contains_key(key) && !reqs.iter().all(|r| map.contains_key(r)) {
                        return Ok(false);
                    }
                }
                if o.property_names.is_some()
                    || !o.properties.is_empty()
                    || !o.pattern_properties.is_empty()
                    || o.additional_properties.is_some()
                {
                    for (k, val) in map {
                        budget.tick()?;
                        if let Some(pn) = o.property_names {
                            if !self.valid_node(pn, &Value::String(k.clone()), depth + 1, budget)? {
                                return Ok(false);
                            }
                        }
                        let mut matched = false;
                        if let Some(&sub) = o.properties.get(k) {
                            matched = true;
                            if !self.valid_node(sub, val, depth + 1, budget)? {
                                return Ok(false);
                            }
                        }
                        for (re, sub) in &o.pattern_properties {
                            budget.charge_scan(k.len())?;
                            if re.is_match(k.as_bytes()) {
                                matched = true;
                                if !self.valid_node(*sub, val, depth + 1, budget)? {
                                    return Ok(false);
                                }
                            }
                        }
                        if !matched {
                            if let Some(ap) = o.additional_properties {
                                if !self.valid_node(ap, val, depth + 1, budget)? {
                                    return Ok(false);
                                }
                            }
                        }
                    }
                }
            }
            Value::Array(arr) => {
                if let Some(min) = o.min_items {
                    if arr.len() < min {
                        return Ok(false);
                    }
                }
                if let Some(max) = o.max_items {
                    if arr.len() > max {
                        return Ok(false);
                    }
                }
                if o.unique_items {
                    for i in 0..arr.len() {
                        for j in (i + 1)..arr.len() {
                            budget.tick_unique_pair()?;
                            if json_eq(&arr[i], &arr[j], budget)? {
                                return Ok(false);
                            }
                        }
                    }
                }
                if !o.prefix_items.is_empty() {
                    for (item, &sub) in arr.iter().zip(&o.prefix_items) {
                        if !self.valid_node(sub, item, depth + 1, budget)? {
                            return Ok(false);
                        }
                    }
                    if let Some(sub) = o.items {
                        for item in arr.iter().skip(o.prefix_items.len()) {
                            if !self.valid_node(sub, item, depth + 1, budget)? {
                                return Ok(false);
                            }
                        }
                    }
                } else if let Some(tuple) = &o.tuple_items {
                    for (item, &sub) in arr.iter().zip(tuple) {
                        if !self.valid_node(sub, item, depth + 1, budget)? {
                            return Ok(false);
                        }
                    }
                    if let Some(ai) = o.additional_items {
                        for item in arr.iter().skip(tuple.len()) {
                            if !self.valid_node(ai, item, depth + 1, budget)? {
                                return Ok(false);
                            }
                        }
                    }
                } else if let Some(sub) = o.items {
                    for item in arr {
                        if !self.valid_node(sub, item, depth + 1, budget)? {
                            return Ok(false);
                        }
                    }
                }
                if let Some(c) = o.contains {
                    let mut count = 0usize;
                    for item in arr {
                        if self.valid_node(c, item, depth + 1, budget)? {
                            count += 1;
                        }
                    }
                    let min_c = o.min_contains.unwrap_or(1);
                    if count < min_c {
                        return Ok(false);
                    }
                    if let Some(max_c) = o.max_contains {
                        if count > max_c {
                            return Ok(false);
                        }
                    }
                }
            }
            Value::String(s) => {
                if o.min_length.is_some() || o.max_length.is_some() {
                    budget.charge_scan(s.len())?;
                    let len = s.chars().count();
                    if let Some(min) = o.min_length {
                        if len < min {
                            return Ok(false);
                        }
                    }
                    if let Some(max) = o.max_length {
                        if len > max {
                            return Ok(false);
                        }
                    }
                }
                if let Some(re) = &o.pattern {
                    budget.charge_scan(s.len())?;
                    if !re.is_match(s.as_bytes()) {
                        return Ok(false);
                    }
                }
            }
            Value::Number(num) => {
                let Some(n) = parse_num(num) else {
                    return Ok(false);
                };
                if let Some(min) = o.minimum {
                    if cmp_num(n, min).is_none_or(|ord| ord == Ordering::Less) {
                        return Ok(false);
                    }
                }
                if let Some(max) = o.maximum {
                    if cmp_num(n, max).is_none_or(|ord| ord == Ordering::Greater) {
                        return Ok(false);
                    }
                }
                if let Some(emin) = o.exclusive_minimum {
                    if cmp_num(n, emin).is_none_or(|ord| ord != Ordering::Greater) {
                        return Ok(false);
                    }
                }
                if let Some(emax) = o.exclusive_maximum {
                    if cmp_num(n, emax).is_none_or(|ord| ord != Ordering::Less) {
                        return Ok(false);
                    }
                }
                if let Some((d, d_dec)) = o.multiple_of {
                    match (n, d) {
                        (SchemaNum::Int(ni), SchemaNum::Int(di)) => {
                            if ni % di != 0 {
                                return Ok(false);
                            }
                        }
                        _ => {
                            let n_dec = parse_decimal_str(&num.to_string());
                            match (n_dec, d_dec) {
                                (Some(nd), Some(dd)) => {
                                    if !is_decimal_multiple_of(nd, dd) {
                                        return Ok(false);
                                    }
                                }
                                _ => return Ok(false),
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for &sub in &o.all_of {
            if !self.valid_node(sub, v, depth + 1, budget)? {
                return Ok(false);
            }
        }
        if let Some(any) = &o.any_of {
            let mut matched = false;
            for &sub in any {
                if self.valid_node(sub, v, depth + 1, budget)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        if let Some(one) = &o.one_of {
            let mut hits = 0usize;
            for &sub in one {
                if self.valid_node(sub, v, depth + 1, budget)? {
                    hits += 1;
                    if hits > 1 {
                        return Ok(false);
                    }
                }
            }
            if hits != 1 {
                return Ok(false);
            }
        }
        if let Some(not) = o.not {
            if self.valid_node(not, v, depth + 1, budget)? {
                return Ok(false);
            }
        }
        if let Some(if_s) = o.if_schema {
            if self.valid_node(if_s, v, depth + 1, budget)? {
                if let Some(then_s) = o.then_schema {
                    if !self.valid_node(then_s, v, depth + 1, budget)? {
                        return Ok(false);
                    }
                }
            } else if let Some(else_s) = o.else_schema {
                if !self.valid_node(else_s, v, depth + 1, budget)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

fn matches_type(v: &Value, mask: u8) -> bool {
    match v {
        Value::Null => mask & T_NULL != 0,
        Value::Bool(_) => mask & T_BOOL != 0,
        Value::String(_) => mask & T_STR != 0,
        Value::Array(_) => mask & T_ARR != 0,
        Value::Object(_) => mask & T_OBJ != 0,
        Value::Number(n) => {
            if mask & T_NUM != 0 {
                return true;
            }
            if mask & T_INT != 0 {
                return n.is_i64()
                    || n.is_u64()
                    || n.as_f64()
                        .is_some_and(|f| f.is_finite() && f.fract() == 0.0);
            }
            false
        }
    }
}

/// JSON Schema equality (RFC 8259 values, exact numeric comparison, bounded by `WorkBudget`).
fn json_eq(a: &Value, b: &Value, budget: &mut WorkBudget) -> Result<bool, BudgetExhausted> {
    budget.tick()?;
    match (a, b) {
        (Value::Null, Value::Null) => Ok(true),
        (Value::Bool(x), Value::Bool(y)) => Ok(x == y),
        (Value::String(x), Value::String(y)) => Ok(x == y),
        (Value::Number(x), Value::Number(y)) => match (parse_num(x), parse_num(y)) {
            (Some(nx), Some(ny)) => Ok(cmp_num(nx, ny) == Some(std::cmp::Ordering::Equal)),
            _ => Ok(false),
        },
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                return Ok(false);
            }
            for (ai, bi) in x.iter().zip(y) {
                if !json_eq(ai, bi, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(x), Value::Object(y)) => {
            if x.len() != y.len() {
                return Ok(false);
            }
            for (k, xv) in x {
                let Some(yv) = y.get(k) else {
                    return Ok(false);
                };
                if !json_eq(xv, yv, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_core_keywords_and_local_refs() {
        let s = Schema::compile(&json!({
            "$defs": {
                "city": { "type": "string", "minLength": 1, "pattern": "^[A-Za-z ]+$" }
            },
            "type": "object",
            "properties": {
                "city": { "$ref": "#/$defs/city" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
            },
            "required": ["city"],
            "additionalProperties": false
        }))
        .expect("compile");
        assert!(s.is_valid(&json!({"city": "Paris", "limit": 10})));
        assert!(s.is_valid(&json!({"city": "Paris", "limit": 10.0})));
        assert!(!s.is_valid(&json!({"city": "Paris", "limit": 10.5})));
        assert!(!s.is_valid(&json!({"city": "123"})));
        assert!(!s.is_valid(&json!({"city": "Paris", "extra": true})));
        assert!(!s.is_valid(&json!({})));
    }

    #[test]
    fn rejects_remote_refs_and_bad_types() {
        assert!(Schema::compile(&json!({"$ref": "https://example.com/a.json"})).is_err());
        assert!(Schema::compile(&json!({"$ref": "file:///etc/passwd"})).is_err());
        assert!(Schema::compile(&json!({"type": 12})).is_err());
        assert!(Schema::compile(&json!({"type": "bogus"})).is_err());
        assert!(Schema::compile(&json!({"$ref": "#/$defs/missing"})).is_err());
    }

    #[test]
    fn recursive_local_ref_compiles_and_terminates() {
        let s = Schema::compile(&json!({
            "$defs": {
                "node": {
                    "type": "object",
                    "properties": {
                        "next": { "$ref": "#/$defs/node" }
                    }
                }
            },
            "$ref": "#/$defs/node"
        }))
        .expect("compile");
        assert!(s.is_valid(&json!({"next": {"next": {}}})));
        assert!(!s.is_valid(&json!({"next": 5})));
    }

    #[test]
    fn rejects_unsupported_assertion_keywords_at_compile_time() {
        for bad in [
            json!({"type": "object", "dependentSchemas": {"a": {"required": ["b"]}}}),
            json!({"type": "object", "dependencies": {"a": ["b"]}}),
            json!({"type": "object", "unevaluatedProperties": false}),
            json!({"type": "array", "unevaluatedItems": false}),
            json!({"type": "string", "format": "email"}),
            json!({"type": "string", "contentMediaType": "application/json"}),
            json!({"type": "string", "contentEncoding": "base64"}),
            json!({"$anchor": "x", "type": "string"}),
            json!({"then": {"type": "string"}}),
            json!({"minContains": 2}),
            json!({"type": "array", "items": {"type": "string"}, "additionalItems": false}),
            json!({"unknownKeyword": true}),
        ] {
            assert!(
                Schema::compile(&bad).is_err(),
                "expected compile error for {bad}"
            );
        }
        // Known metadata / annotation / x-* keywords compile cleanly alongside implemented assertions.
        let ok = Schema::compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.com/tool.json",
            "title": "Tool",
            "description": "Metadata allowed",
            "default": {"a": 1, "b": 2},
            "examples": [{"a": 1, "b": 2}],
            "$comment": "ok",
            "readOnly": true,
            "writeOnly": false,
            "deprecated": false,
            "x-busbar-owner": "security",
            "type": "object",
            "dependentRequired": {"a": ["b"]}
        }))
        .expect("metadata keywords must compile");
        assert!(ok.is_valid(&json!({"a": 1, "b": 2})));
        assert!(!ok.is_valid(&json!({"a": 1})));
    }

    #[test]
    fn preserves_exact_64bit_integer_comparisons() {
        // 2^53 = 9007199254740992; 2^53 + 1 = 9007199254740993 collapses to 2^53 in f64!
        let max =
            Schema::compile(&json!({"type": "integer", "maximum": 9_007_199_254_740_992_i64}))
                .expect("compile");
        assert!(max.is_valid(&json!(9_007_199_254_740_992_i64)));
        assert!(!max.is_valid(&json!(9_007_199_254_740_993_i64)));

        let min =
            Schema::compile(&json!({"type": "integer", "minimum": 9_007_199_254_740_993_i64}))
                .expect("compile");
        assert!(!min.is_valid(&json!(9_007_199_254_740_992_i64)));
        assert!(min.is_valid(&json!(9_007_199_254_740_993_i64)));

        let emax = Schema::compile(
            &json!({"type": "integer", "exclusiveMaximum": 9_007_199_254_740_993_i64}),
        )
        .expect("compile");
        assert!(emax.is_valid(&json!(9_007_199_254_740_992_i64)));
        assert!(!emax.is_valid(&json!(9_007_199_254_740_993_i64)));

        let mult = Schema::compile(&json!({"type": "integer", "multipleOf": 2})).expect("compile");
        assert!(mult.is_valid(&json!(9_007_199_254_740_992_i64)));
        assert!(!mult.is_valid(&json!(9_007_199_254_740_993_i64)));

        let exact_const = Schema::compile(&json!({"const": u64::MAX})).expect("compile");
        assert!(exact_const.is_valid(&json!(u64::MAX)));
        assert!(!exact_const.is_valid(&json!(u64::MAX - 1)));
    }

    #[test]
    fn enforces_validation_work_budget_and_unique_items_cap() {
        // Exponentially branching recursive $ref wrapped in `not` must exhaust budget instead of passing.
        let bomb = Schema::compile(&json!({
            "not": {
                "anyOf": [
                    {"$ref": "#"},
                    {"$ref": "#"}
                ]
            }
        }))
        .expect("compile");
        assert_eq!(bomb.validate(&json!(1)), Err(BudgetExhausted));

        // Large distinct array under uniqueItems hits MAX_UNIQUE_PAIRS (200 * 199 / 2 = 19900 > 10000).
        let uniq =
            Schema::compile(&json!({"type": "array", "uniqueItems": true})).expect("compile");
        let big: Value = Value::Array((0..200).map(Value::from).collect());
        assert_eq!(uniq.validate(&big), Err(BudgetExhausted));
    }

    #[test]
    fn non_integer_multiple_of_uses_exact_decimals_at_large_quotients() {
        let s = Schema::compile(&json!({"type": "number", "multipleOf": 0.01})).expect("compile");
        assert!(!s.is_valid(&json!(10_000_000.005)));
        assert!(s.is_valid(&json!(10_000_000.01)));
        assert!(s.is_valid(&json!(0.3)));

        let s1 = Schema::compile(&json!({"type": "number", "multipleOf": 1})).expect("compile");
        assert!(!s1.is_valid(&json!(600_000_000.5)));
        assert!(s1.is_valid(&json!(600_000_000.0)));
    }

    #[test]
    fn ecma_shorthand_classes_reject_non_ascii_digits_and_words() {
        let s =
            Schema::compile(&json!({"type": "string", "pattern": r"^\d{4}$"})).expect("compile");
        assert!(s.is_valid(&json!("1234")));
        // Arabic-Indic digits (U+0661..U+0664) must not match ECMA-262 `\d`.
        assert!(!s.is_valid(&json!("\u{0661}\u{0662}\u{0663}\u{0664}")));

        let sw = Schema::compile(&json!({"type": "string", "pattern": r"^\w+$"})).expect("compile");
        assert!(sw.is_valid(&json!("abc_1")));
        assert!(!sw.is_valid(&json!("café")));

        let sd = Schema::compile(&json!({"type": "string", "pattern": r"^\D+$"})).expect("compile");
        assert!(!sd.is_valid(&json!("1")));
        assert!(sd.is_valid(&json!("\u{0661}")));
    }

    #[test]
    fn draft_07_ignores_ref_siblings_while_2020_12_enforces_them() {
        let draft07 = Schema::compile(&json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "definitions": {
                "base": { "type": "object", "properties": { "id": { "type": "integer" } } }
            },
            "$ref": "#/definitions/base",
            "additionalProperties": false
        }))
        .expect("compile");
        assert!(draft07.is_valid(&json!({"id": 1})));

        let draft2020 = Schema::compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$defs": {
                "base": { "type": "object", "properties": { "id": { "type": "integer" } } }
            },
            "$ref": "#/$defs/base",
            "additionalProperties": false
        }))
        .expect("compile");
        assert!(!draft2020.is_valid(&json!({"id": 1})));
    }

    #[test]
    fn property_names_and_literal_values_named_ref_are_allowed() {
        let prop_ref = Schema::compile(&json!({
            "type": "object",
            "properties": {
                "$ref": { "type": "string" },
                "$dynamicRef": { "type": "integer" }
            },
            "required": ["$ref"]
        }))
        .expect("property named $ref must compile");
        assert!(prop_ref.is_valid(&json!({"$ref": "ok", "$dynamicRef": 7})));
        assert!(!prop_ref.is_valid(&json!({"$ref": 123})));

        let const_ref = Schema::compile(&json!({
            "type": "object",
            "properties": {
                "payload": { "const": { "$ref": "https://example.com/a.json" } }
            }
        }))
        .expect("literal $ref inside const must compile");
        assert!(const_ref.is_valid(&json!({"payload": {"$ref": "https://example.com/a.json"}})));

        assert!(Schema::compile(&json!({
            "$defs": { "unused": { "$ref": "https://example.com/a.json" } }
        }))
        .is_err());
        assert!(Schema::compile(&json!({
            "properties": { "$ref": { "$ref": "https://example.com/a.json" } }
        }))
        .is_err());
    }

    #[test]
    fn percent_encoded_slashes_in_local_ref_fragment_resolve_pointer_tokens() {
        let s = Schema::compile(&json!({
            "$defs": {
                "city": { "type": "string", "minLength": 2 },
                "a/b": { "type": "integer" }
            },
            "type": "object",
            "properties": {
                "c1": { "$ref": "#/$defs%2Fcity" },
                "c2": { "$ref": "#%2F$defs%2Fcity" },
                "ab": { "$ref": "#/$defs/a~1b" }
            },
            "required": ["c1", "c2", "ab"]
        }))
        .expect("percent-encoded fragment slashes must resolve");
        assert!(s.is_valid(&json!({"c1": "NY", "c2": "LA", "ab": 42})));
        assert!(!s.is_valid(&json!({"c1": "X", "c2": "LA", "ab": 42})));
    }

    /// Assert which strings the ECMA-262 regex `pat` accepts and rejects as a `pattern`.
    fn check_pattern(pat: &str, accepts: &[&str], rejects: &[&str]) {
        let s = Schema::compile(&json!({ "pattern": pat }))
            .unwrap_or_else(|e| panic!("{pat:?} must compile: {e}"));
        for ok in accepts {
            assert!(s.is_valid(&json!(ok)), "{pat:?} must accept {ok:?}");
        }
        for bad in rejects {
            assert!(!s.is_valid(&json!(bad)), "{pat:?} must reject {bad:?}");
        }
    }

    #[test]
    fn a_hyphen_next_to_a_class_escape_is_a_literal() {
        check_pattern(r"^[+-\d]+$", &["+-123"], &["../", ",", "/"]);
        check_pattern(r"^[\w-~]+$", &["a-~", "_"], &["`", "{", "|"]);
        check_pattern(r"^[\w-.]+$", &["a-b.c"], &["/", "`"]);
        check_pattern(r"^[\w-z]+$", &["-", "az_"], &["`", "{"]);
        check_pattern(r"^[\d-\w]+$", &["1-a"], &["/", ":"]);
        // Real ranges, and a hyphen at either edge, keep their meaning.
        check_pattern(r"^[a-c\d]+$", &["abc1"], &["-", "d"]);
        check_pattern(r"^[-a]+$", &["-a"], &["b"]);
        check_pattern(r"^[a-]+$", &["-a"], &["b"]);
        check_pattern(
            r"^[\x41-\x43\u0061-\u0063]+$",
            &["ABCabc"],
            &["D", "-", "x"],
        );
    }

    #[test]
    fn ecma_class_literals_are_not_set_operators() {
        check_pattern(r#"^[^<>&&"]*$"#, &["abc", ""], &["<", ">", "&", "\""]);
        check_pattern("^[^;&&|]+$", &["abc"], &["a;b", "a&b", "a|b"]);
        check_pattern("^[a~~b]+$", &["a~b"], &["c"]);
        // The range `+` to `-`.
        check_pattern("^[+--]+$", &["+,-"], &["a", "."]);
        // `[` is a literal inside a class, and there are no POSIX classes.
        check_pattern("^[a[b]+$", &["a[b"], &["c"]);
        check_pattern("^[[:alpha:]]$", &["a]", "[]"], &["a", "z"]);
    }

    #[test]
    fn whitespace_and_dot_follow_ecma() {
        for negated in [r"^\S+$", r"^[\S]+$"] {
            check_pattern(
                negated,
                &["abc", "\u{0085}"],
                &["\u{FEFF}", " ", "\u{2028}"],
            );
        }
        for space in [r"^\s$", r"^[\s]$"] {
            check_pattern(
                space,
                &["\u{FEFF}", " ", "\t", "\u{00A0}", "\u{2029}"],
                &["\u{0085}", "a"],
            );
        }
        check_pattern(
            "^.*$",
            &["abc", "", "\u{0085}"],
            &["a\rb", "a\nb", "a\u{2028}b", "a\u{2029}b"],
        );
        // Escaped or inside a class, a dot is a literal.
        check_pattern(r"^\.[.]$", &[".."], &["a.", ".a"]);
    }

    #[test]
    fn dot_keeps_an_inline_dotall_flag() {
        let terminators = &["a\rb", "a\nb", "a\u{2028}b", "a\u{2029}b"];
        for dotall in [
            "(?s)^.*$",
            "^(?s:.*)$",
            "^(?s:(.)*)$",
            "^(?is-m:.*)$",
            "^(?:x|(?s)y|.*)$",
        ] {
            check_pattern(dotall, terminators, &[]);
        }
        // The flag ends with its group, and a dot it does not reach follows ECMA-262.
        for scoped in [
            "^(?s:x?).*$",
            "^(?:(?s)x?).*$",
            "(?s)^(?-s:.*)$",
            "^(?-s).*$",
            "^(?i:.*)$",
            "^(?P<s>.*)$",
            r"^\(?s?.*$",
        ] {
            check_pattern(scoped, &["abc"], terminators);
        }
        check_pattern("^(?s:.).$", &["\ra"], &["a\r"]);
    }

    #[test]
    fn prefix_items_never_combine_with_legacy_tuple_keywords() {
        for bad in [
            json!({
                "prefixItems": [{"type": "string"}],
                "items": [{"type": "string"}],
                "additionalItems": false
            }),
            json!({"prefixItems": [{"type": "string"}], "items": [{"type": "string"}]}),
            json!({
                "$schema": "http://json-schema.org/draft-07/schema#",
                "prefixItems": [{}],
                "items": {"type": "string"}
            }),
        ] {
            assert!(
                Schema::compile(&bad).is_err(),
                "expected compile error for {bad}"
            );
        }
        let ok = Schema::compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "prefixItems": [{"type": "integer"}],
            "items": {"type": "string"}
        }))
        .expect("prefixItems with schema-form items must compile");
        assert!(ok.is_valid(&json!([1, "a", "b"])));
        assert!(!ok.is_valid(&json!(["a", "b"])));
        assert!(!ok.is_valid(&json!([1, 2])));
    }

    #[test]
    fn string_scans_are_charged_to_a_byte_budget() {
        let long = "a".repeat(256 * 1024);
        // Ten doubling levels reach `leaf` 1024 times, well inside the step and depth budgets: 256 MiB of scans.
        let doubling = |leaf: Value| {
            let mut defs = serde_json::Map::new();
            for i in 0..10 {
                let next = json!({ "$ref": format!("#/$defs/d{}", i + 1) });
                defs.insert(format!("d{i}"), json!({ "allOf": [next, next] }));
            }
            defs.insert("d10".to_owned(), leaf);
            Schema::compile(&json!({ "$defs": defs, "$ref": "#/$defs/d0" })).expect("compile")
        };
        let mut keyed = serde_json::Map::new();
        keyed.insert(long.clone(), json!(1));
        for (leaf, instance) in [
            (json!({"pattern": "^[a-z]*$"}), json!(long)),
            (json!({"minLength": 1}), json!(long)),
            (
                json!({"patternProperties": {"^[a-z]*$": true}}),
                Value::Object(keyed),
            ),
        ] {
            let s = doubling(leaf.clone());
            assert_eq!(s.validate(&instance), Err(BudgetExhausted), "{leaf}");
            assert_eq!(s.validate(&json!("a")), Ok(true), "{leaf}");
        }
        // A large string scanned once is ordinary traffic.
        let once =
            Schema::compile(&json!({"pattern": "^[a-z]*$", "minLength": 1})).expect("compile");
        assert_eq!(once.validate(&json!("a".repeat(1 << 20))), Ok(true));
    }
}
