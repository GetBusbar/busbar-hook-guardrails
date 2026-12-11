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
    minimum: Option<f64>,
    maximum: Option<f64>,
    exclusive_minimum: Option<f64>,
    exclusive_maximum: Option<f64>,
    multiple_of: Option<f64>,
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

fn compile_regex(pat: &str) -> Result<Regex, String> {
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
                .hybrid_cache_capacity(REGEX_SIZE_LIMIT),
        )
        .build(pat)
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

fn as_finite_f64(v: &Value, kw: &str) -> Result<f64, String> {
    v.as_f64()
        .filter(|n| n.is_finite())
        .ok_or_else(|| format!("{kw} must be a finite number"))
}

/// Percent-decode a URI fragment segment, then unescape JSON Pointer tokens (`~1` -> `/`, `~0` -> `~`).
fn decode_pointer_token(seg: &str) -> Result<String, String> {
    let b = seg.as_bytes();
    let mut raw = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                raw.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        raw.push(b[i]);
        i += 1;
    }
    let s = String::from_utf8(raw).map_err(|_| format!("invalid UTF-8 in $ref segment {seg:?}"))?;
    Ok(s.replace("~1", "/").replace("~0", "~"))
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
    let Some(rest) = frag.strip_prefix('/') else {
        return Err(format!("unsupported $ref anchor {ptr:?}"));
    };
    let mut cur = root;
    for seg in rest.split('/') {
        let key = decode_pointer_token(seg)?;
        cur = match cur {
            Value::Object(m) => m
                .get(&key)
                .ok_or_else(|| format!("unresolved $ref {ptr:?}"))?,
            Value::Array(a) => {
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

/// Reject any non-local `$ref` / `$dynamicRef` / `$recursiveRef` anywhere in the schema tree.
fn check_refs(v: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("schema nested too deeply".to_owned());
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref" || k == "$dynamicRef" || k == "$recursiveRef" {
                    let s = x.as_str().ok_or_else(|| format!("{k} must be a string"))?;
                    if !s.starts_with('#') {
                        return Err(format!("remote reference {s:?} is not allowed"));
                    }
                    if k != "$ref" {
                        return Err(format!("{k} is not supported"));
                    }
                }
                check_refs(x, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_refs(x, depth + 1)),
        _ => Ok(()),
    }
}

struct Compiler<'a> {
    root: &'a Value,
    nodes: Vec<Node>,
    refs: HashMap<String, usize>,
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
                let mut o = ObjSchema::default();
                if let Some(r) = m.get("$ref") {
                    let ptr = r
                        .as_str()
                        .ok_or_else(|| "$ref must be a string".to_owned())?;
                    o.ref_target = Some(self.compile_ref(ptr, depth)?);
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
                    o.minimum = Some(as_finite_f64(n, "minimum")?);
                }
                if let Some(n) = m.get("maximum") {
                    o.maximum = Some(as_finite_f64(n, "maximum")?);
                }
                if let Some(n) = m.get("exclusiveMinimum") {
                    o.exclusive_minimum = Some(as_finite_f64(n, "exclusiveMinimum")?);
                }
                if let Some(n) = m.get("exclusiveMaximum") {
                    o.exclusive_maximum = Some(as_finite_f64(n, "exclusiveMaximum")?);
                }
                if let Some(n) = m.get("multipleOf") {
                    let d = as_finite_f64(n, "multipleOf")?;
                    if d <= 0.0 {
                        return Err("multipleOf must be strictly positive".to_owned());
                    }
                    o.multiple_of = Some(d);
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

impl Schema {
    /// Compile a JSON Schema value, rejecting remote references and invalid keywords.
    pub(crate) fn compile(root: &Value) -> Result<Schema, String> {
        if !root.is_object() && !root.is_boolean() {
            return Err("schema must be an object or boolean".to_owned());
        }
        check_refs(root, 0)?;
        let mut compiler = Compiler {
            root,
            nodes: Vec::new(),
            refs: HashMap::new(),
        };
        let root_idx = compiler.compile_ref("#", 0)?;
        Ok(Schema {
            nodes: compiler.nodes,
            root: root_idx,
        })
    }

    /// Return true when `instance` satisfies this schema.
    pub(crate) fn is_valid(&self, instance: &Value) -> bool {
        self.valid_node(self.root, instance, 0)
    }

    fn valid_node(&self, idx: usize, v: &Value, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        match &self.nodes[idx] {
            Node::Bool(b) => *b,
            Node::Obj(o) => self.valid_obj(o, v, depth),
        }
    }

    fn valid_obj(&self, o: &ObjSchema, v: &Value, depth: usize) -> bool {
        if let Some(target) = o.ref_target {
            if !self.valid_node(target, v, depth + 1) {
                return false;
            }
        }
        if let Some(mask) = o.types {
            if !matches_type(v, mask) {
                return false;
            }
        }
        if let Some(c) = &o.const_val {
            if !json_eq(v, c) {
                return false;
            }
        }
        if let Some(list) = &o.enum_vals {
            if !list.iter().any(|e| json_eq(v, e)) {
                return false;
            }
        }
        match v {
            Value::Object(map) => {
                if let Some(min) = o.min_properties {
                    if map.len() < min {
                        return false;
                    }
                }
                if let Some(max) = o.max_properties {
                    if map.len() > max {
                        return false;
                    }
                }
                for req in &o.required {
                    if !map.contains_key(req) {
                        return false;
                    }
                }
                for (key, reqs) in &o.dependent_required {
                    if map.contains_key(key) && !reqs.iter().all(|r| map.contains_key(r)) {
                        return false;
                    }
                }
                for (k, val) in map {
                    if let Some(pn) = o.property_names {
                        if !self.valid_node(pn, &Value::String(k.clone()), depth + 1) {
                            return false;
                        }
                    }
                    let mut matched = false;
                    if let Some(&sub) = o.properties.get(k) {
                        matched = true;
                        if !self.valid_node(sub, val, depth + 1) {
                            return false;
                        }
                    }
                    for (re, sub) in &o.pattern_properties {
                        if re.is_match(k.as_bytes()) {
                            matched = true;
                            if !self.valid_node(*sub, val, depth + 1) {
                                return false;
                            }
                        }
                    }
                    if !matched {
                        if let Some(ap) = o.additional_properties {
                            if !self.valid_node(ap, val, depth + 1) {
                                return false;
                            }
                        }
                    }
                }
            }
            Value::Array(arr) => {
                if let Some(min) = o.min_items {
                    if arr.len() < min {
                        return false;
                    }
                }
                if let Some(max) = o.max_items {
                    if arr.len() > max {
                        return false;
                    }
                }
                if o.unique_items {
                    for i in 0..arr.len() {
                        for j in (i + 1)..arr.len() {
                            if json_eq(&arr[i], &arr[j]) {
                                return false;
                            }
                        }
                    }
                }
                if !o.prefix_items.is_empty() {
                    for (item, &sub) in arr.iter().zip(&o.prefix_items) {
                        if !self.valid_node(sub, item, depth + 1) {
                            return false;
                        }
                    }
                    if let Some(sub) = o.items {
                        for item in arr.iter().skip(o.prefix_items.len()) {
                            if !self.valid_node(sub, item, depth + 1) {
                                return false;
                            }
                        }
                    }
                } else if let Some(tuple) = &o.tuple_items {
                    for (item, &sub) in arr.iter().zip(tuple) {
                        if !self.valid_node(sub, item, depth + 1) {
                            return false;
                        }
                    }
                    if let Some(ai) = o.additional_items {
                        for item in arr.iter().skip(tuple.len()) {
                            if !self.valid_node(ai, item, depth + 1) {
                                return false;
                            }
                        }
                    }
                } else if let Some(sub) = o.items {
                    for item in arr {
                        if !self.valid_node(sub, item, depth + 1) {
                            return false;
                        }
                    }
                }
                if let Some(c) = o.contains {
                    let count = arr
                        .iter()
                        .filter(|item| self.valid_node(c, item, depth + 1))
                        .count();
                    let min_c = o.min_contains.unwrap_or(1);
                    if count < min_c {
                        return false;
                    }
                    if let Some(max_c) = o.max_contains {
                        if count > max_c {
                            return false;
                        }
                    }
                }
            }
            Value::String(s) => {
                if o.min_length.is_some() || o.max_length.is_some() {
                    let len = s.chars().count();
                    if let Some(min) = o.min_length {
                        if len < min {
                            return false;
                        }
                    }
                    if let Some(max) = o.max_length {
                        if len > max {
                            return false;
                        }
                    }
                }
                if let Some(re) = &o.pattern {
                    if !re.is_match(s.as_bytes()) {
                        return false;
                    }
                }
            }
            Value::Number(num) => {
                let Some(n) = num.as_f64() else {
                    return false;
                };
                if let Some(min) = o.minimum {
                    if n < min {
                        return false;
                    }
                }
                if let Some(max) = o.maximum {
                    if n > max {
                        return false;
                    }
                }
                if let Some(emin) = o.exclusive_minimum {
                    if n <= emin {
                        return false;
                    }
                }
                if let Some(emax) = o.exclusive_maximum {
                    if n >= emax {
                        return false;
                    }
                }
                if let Some(d) = o.multiple_of {
                    let q = n / d;
                    if !q.is_finite() || (q - q.round()).abs() > 1e-9 * q.abs().max(1.0) {
                        return false;
                    }
                }
            }
            _ => {}
        }
        for &sub in &o.all_of {
            if !self.valid_node(sub, v, depth + 1) {
                return false;
            }
        }
        if let Some(any) = &o.any_of {
            if !any.iter().any(|&sub| self.valid_node(sub, v, depth + 1)) {
                return false;
            }
        }
        if let Some(one) = &o.one_of {
            let mut hits = 0usize;
            for &sub in one {
                if self.valid_node(sub, v, depth + 1) {
                    hits += 1;
                    if hits > 1 {
                        return false;
                    }
                }
            }
            if hits != 1 {
                return false;
            }
        }
        if let Some(not) = o.not {
            if self.valid_node(not, v, depth + 1) {
                return false;
            }
        }
        if let Some(if_s) = o.if_schema {
            if self.valid_node(if_s, v, depth + 1) {
                if let Some(then_s) = o.then_schema {
                    if !self.valid_node(then_s, v, depth + 1) {
                        return false;
                    }
                }
            } else if let Some(else_s) = o.else_schema {
                if !self.valid_node(else_s, v, depth + 1) {
                    return false;
                }
            }
        }
        true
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

/// JSON Schema equality (RFC 8259 values, treating numerically equal integer and float literals as equal).
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                xi == yi
            } else if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
                xu == yu
            } else if let (Some(xf), Some(yf)) = (x.as_f64(), y.as_f64()) {
                xf == yf
            } else {
                false
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(ai, bi)| json_eq(ai, bi))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, xv)| y.get(k).is_some_and(|yv| json_eq(xv, yv)))
        }
        _ => false,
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
}
