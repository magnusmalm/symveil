//! Streaming restore.
//!
//! A placeholder is `@@sv:` + hex + `@@`. New tokens are 16 hex digits. Tokens
//! minted before the keyed placeholder are 8 hex digits and still restore.
//! Chunk boundaries can land inside that token, or inside a UTF-8 scalar that sits
//! next to it. `ByteRestorer` holds back an incomplete UTF-8 tail and any suffix
//! that is still a legal prefix of a placeholder, then emits the restored prefix.
//!
//! Tool-call and text streams also split one placeholder across two JSON strings
//! (separate SSE deltas). The bytes between those strings are framing, not the rest
//! of the token, so a flat byte scan leaves the fragments unrestored. `SseRestorer`
//! keeps a carry per logical stream — one tool call, or one text block — and flushes
//! a trailing partial token when that block ends.

use std::collections::HashMap;

use serde_json::Value;

use crate::vault::TOKEN_LEN;

pub struct StreamRestorer {
    carry: String,
    map: HashMap<String, String>,
    json_escape: bool,
    restored: usize,
    unknown: usize,
    carry_unknown: usize,
}

impl StreamRestorer {
    pub fn new(map: HashMap<String, String>, json_escape: bool) -> Self {
        Self {
            carry: String::new(),
            map,
            json_escape,
            restored: 0,
            unknown: 0,
            carry_unknown: 0,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        if self.carry.is_empty() && !chunk.contains('@') {
            return chunk.to_string();
        }
        let mut data = String::with_capacity(self.carry.len() + chunk.len());
        data.push_str(&self.carry);
        data.push_str(chunk);
        let (emit, hold, restored, unknown) = restore_with_hold(&data, &self.map, self.json_escape);
        self.restored += restored;
        self.unknown += unknown;
        self.carry = hold;
        emit
    }

    pub fn finish(&mut self) -> String {
        let carry = std::mem::take(&mut self.carry);
        if carry.contains("@@sv:") {
            self.carry_unknown += 1;
        }
        carry
    }

    pub fn restored(&self) -> usize {
        self.restored
    }

    pub fn unknown(&self) -> usize {
        self.unknown + self.carry_unknown
    }

    fn carry_unknown(&self) -> usize {
        self.carry_unknown
    }
}

pub struct ByteRestorer {
    pending: Vec<u8>,
    inner: StreamRestorer,
}

impl ByteRestorer {
    pub fn new(map: HashMap<String, String>, json_escape: bool) -> Self {
        Self {
            pending: Vec::new(),
            inner: StreamRestorer::new(map, json_escape),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        if self.pending.is_empty() && !chunk.contains(&b'@') {
            if let Ok(text) = std::str::from_utf8(chunk) {
                return self.inner.push(text);
            }
        }
        self.pending.extend_from_slice(chunk);
        let decoded = drain_valid_utf8(&mut self.pending);
        self.inner.push(&decoded)
    }

    pub fn finish(&mut self) -> String {
        let pending = std::mem::take(&mut self.pending);
        let mut out = String::new();
        if !pending.is_empty() {
            let lossy = String::from_utf8_lossy(&pending);
            out.push_str(&self.inner.push(&lossy));
        }
        out.push_str(&self.inner.finish());
        out
    }

    pub fn restored(&self) -> usize {
        self.inner.restored()
    }

    pub fn unknown(&self) -> usize {
        self.inner.unknown()
    }
}

pub fn restore_all(
    bytes: &[u8],
    map: &HashMap<String, String>,
    json_escape: bool,
) -> (Vec<u8>, usize) {
    let (out, restored, _) = restore_bytes(bytes, map, json_escape);
    (out, restored)
}

fn restore_bytes(
    bytes: &[u8],
    map: &HashMap<String, String>,
    json_escape: bool,
) -> (Vec<u8>, usize, usize) {
    let mut restorer = ByteRestorer::new(map.clone(), json_escape);
    let mut out = restorer.push(bytes);
    out.push_str(&restorer.finish());
    (out.into_bytes(), restorer.restored(), restorer.unknown())
}

/// Restore a response body. Free-text strings are restored. Fields that the
/// request walker forwards unchanged — thinking, signatures, citations,
/// reasoning summaries, encrypted content, server-tool inputs — stay
/// byte-identical, including any placeholder the upstream echoed.
pub fn restore_response_body(
    bytes: &[u8],
    map: &HashMap<String, String>,
    json_escape: bool,
) -> (Vec<u8>, usize, usize) {
    let Ok(mut value) = serde_json::from_slice::<Value>(bytes) else {
        return restore_bytes(bytes, map, json_escape);
    };
    let mut walk = Walk::default();
    restore_tree(&mut value, map, None, &mut walk);
    match serde_json::to_vec(&value) {
        Ok(out) => (out, walk.restored, walk.unknown),
        Err(_) => restore_bytes(bytes, map, json_escape),
    }
}

/// Restore a Gemini `generateContent` body or a JSON array of streamed
/// responses. Placeholders split across array elements of the same part are
/// joined. `thoughtSignature` is not read.
pub fn restore_gemini_body(
    bytes: &[u8],
    map: &HashMap<String, String>,
    json_escape: bool,
) -> (Vec<u8>, usize, usize) {
    let Ok(mut value) = serde_json::from_slice::<Value>(bytes) else {
        return restore_bytes(bytes, map, json_escape);
    };
    let mut carry = GeminiCarry::new(map.clone());
    match &mut value {
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                carry.push_document(item, index);
            }
        }
        other => carry.push_document(other, 0),
    }
    carry.finish_into(&mut value);
    match serde_json::to_vec(&value) {
        Ok(out) => (out, carry.restored_count(), carry.unknown_count()),
        Err(_) => restore_bytes(bytes, map, json_escape),
    }
}

struct GeminiCarry {
    map: HashMap<String, String>,
    lanes: HashMap<GeminiLane, StreamRestorer>,
    last: HashMap<GeminiLane, GeminiLoc>,
    doc: usize,
    wrapped: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct GeminiLane {
    candidate: u64,
    part: u64,
    path: String,
}

#[derive(Clone)]
struct GeminiLoc {
    doc: usize,
    wrapped: bool,
}

impl GeminiCarry {
    fn new(map: HashMap<String, String>) -> Self {
        Self {
            map,
            lanes: HashMap::new(),
            last: HashMap::new(),
            doc: 0,
            wrapped: false,
        }
    }

    fn push_document(&mut self, value: &mut Value, doc: usize) {
        self.doc = doc;
        self.wrapped = value
            .get("response")
            .and_then(|item| item.get("candidates"))
            .is_some();
        let map = self.map.clone();
        let doc_index = self.doc;
        let wrapped = self.wrapped;
        restore_gemini_document(value, &mut |candidate, part, path, text, closing| {
            let id = GeminiLane {
                candidate,
                part,
                path: path.to_string(),
            };
            if !self.lanes.contains_key(&id) {
                self.lanes
                    .insert(id.clone(), StreamRestorer::new(map.clone(), false));
            }
            let emit = {
                let lane = self
                    .lanes
                    .get_mut(&id)
                    .expect("gemini lane was just inserted");
                let mut emit = lane.push(text);
                if closing {
                    emit.push_str(&lane.finish());
                }
                emit
            };
            self.last.insert(
                id,
                GeminiLoc {
                    doc: doc_index,
                    wrapped,
                },
            );
            emit
        });
    }

    fn finish_into(&mut self, root: &mut Value) {
        let keys: Vec<GeminiLane> = self.lanes.keys().cloned().collect();
        for key in keys {
            let tail = {
                let Some(lane) = self.lanes.get_mut(&key) else {
                    continue;
                };
                lane.finish()
            };
            if tail.is_empty() {
                continue;
            }
            let Some(loc) = self.last.get(&key).cloned() else {
                continue;
            };
            if let Some(slot) = gemini_string_slot(root, &loc, &key) {
                slot.push_str(&tail);
            }
        }
    }

    fn restored_count(&self) -> usize {
        self.lanes.values().map(StreamRestorer::restored).sum()
    }

    fn unknown_count(&self) -> usize {
        self.lanes.values().map(StreamRestorer::unknown).sum()
    }
}

fn gemini_shaped(value: &Value) -> bool {
    value.get("candidates").is_some()
        || value
            .get("response")
            .and_then(|item| item.get("candidates"))
            .is_some()
}

fn restore_gemini_document(
    value: &mut Value,
    emit: &mut dyn FnMut(u64, u64, &str, &str, bool) -> String,
) {
    let wrapped = value
        .get("response")
        .and_then(|item| item.get("candidates"))
        .is_some();
    let root = if wrapped {
        value.get_mut("response").expect("gemini response wrapper")
    } else {
        value
    };
    let Some(candidates) = root.get_mut("candidates").and_then(Value::as_array_mut) else {
        return;
    };
    for (candidate_index, candidate) in candidates.iter_mut().enumerate() {
        let closing = candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .is_some()
            || candidate
                .get("finish_reason")
                .and_then(Value::as_str)
                .is_some();
        let Some(parts) = candidate
            .pointer_mut("/content/parts")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for (part_index, part) in parts.iter_mut().enumerate() {
            restore_gemini_part(
                part,
                candidate_index as u64,
                part_index as u64,
                closing,
                emit,
            );
        }
    }
}

fn restore_gemini_part(
    part: &mut Value,
    candidate: u64,
    index: u64,
    closing: bool,
    emit: &mut dyn FnMut(u64, u64, &str, &str, bool) -> String,
) {
    let Some(map) = part.as_object() else {
        return;
    };
    let signed = map.contains_key("thoughtSignature")
        || map.contains_key("thought_signature")
        || map.get("thought").and_then(Value::as_bool) == Some(true);
    if !signed {
        if let Some(Value::String(text)) = part.get_mut("text") {
            let next = emit(candidate, index, "text", text, closing);
            *text = next;
        }
    }
    if let Some(args) = part.pointer_mut("/functionCall/args") {
        restore_gemini_strings(args, candidate, index, "args", closing, emit);
    } else if let Some(args) = part.pointer_mut("/function_call/args") {
        restore_gemini_strings(args, candidate, index, "args", closing, emit);
    }
    if let Some(response) = part.pointer_mut("/functionResponse/response") {
        restore_gemini_strings(response, candidate, index, "response", closing, emit);
    } else if let Some(response) = part.pointer_mut("/function_response/response") {
        restore_gemini_strings(response, candidate, index, "response", closing, emit);
    }
    if let Some(Value::String(text)) = part.pointer_mut("/executableCode/code") {
        let next = emit(candidate, index, "code", text, closing);
        *text = next;
    }
    if let Some(Value::String(text)) = part.pointer_mut("/codeExecutionResult/output") {
        let next = emit(candidate, index, "output", text, closing);
        *text = next;
    }
}

fn restore_gemini_strings(
    value: &mut Value,
    candidate: u64,
    part: u64,
    path: &str,
    closing: bool,
    emit: &mut dyn FnMut(u64, u64, &str, &str, bool) -> String,
) {
    match value {
        Value::String(text) => {
            let next = emit(candidate, part, path, text, closing);
            *text = next;
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                let child = format!("{path}.{index}");
                restore_gemini_strings(item, candidate, part, &child, closing, emit);
            }
        }
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                let child_path = format!("{path}.{key}");
                restore_gemini_strings(child, candidate, part, &child_path, closing, emit);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn gemini_continuation(candidate: u64, part: u64, path: &str, tail: &str) -> Value {
    let mut parts = Vec::new();
    for _ in 0..part {
        parts.push(Value::Null);
    }
    parts.push(gemini_part_value(path, tail));
    let mut candidates = Vec::new();
    for _ in 0..candidate {
        candidates.push(Value::Null);
    }
    candidates.push(serde_json::json!({ "content": { "parts": parts } }));
    serde_json::json!({ "candidates": candidates })
}

fn gemini_part_value(path: &str, tail: &str) -> Value {
    if path == "text" {
        return serde_json::json!({ "text": tail });
    }
    if path == "code" {
        return serde_json::json!({ "executableCode": { "code": tail } });
    }
    if path == "output" {
        return serde_json::json!({ "codeExecutionResult": { "output": tail } });
    }
    if let Some(rest) = path.strip_prefix("args.") {
        return serde_json::json!({ "functionCall": { "args": nest_tail(rest, tail) } });
    }
    if let Some(rest) = path.strip_prefix("response.") {
        return serde_json::json!({ "functionResponse": { "response": nest_tail(rest, tail) } });
    }
    serde_json::json!({ "text": tail })
}

fn nest_tail(path: &str, tail: &str) -> Value {
    let mut keys: Vec<&str> = path.split('.').filter(|key| !key.is_empty()).collect();
    let Some(leaf) = keys.pop() else {
        return Value::String(tail.to_string());
    };
    let mut node = serde_json::json!({ leaf: tail });
    for key in keys.into_iter().rev() {
        node = serde_json::json!({ key: node });
    }
    node
}

fn gemini_string_slot<'a>(
    root: &'a mut Value,
    loc: &GeminiLoc,
    lane: &GeminiLane,
) -> Option<&'a mut String> {
    let document = match root {
        Value::Array(items) => items.get_mut(loc.doc)?,
        other if loc.doc == 0 => other,
        _ => return None,
    };
    let body = if loc.wrapped {
        document.get_mut("response")?
    } else {
        document
    };
    let candidate = body
        .get_mut("candidates")?
        .as_array_mut()?
        .get_mut(lane.candidate as usize)?;
    let part = candidate
        .pointer_mut("/content/parts")?
        .as_array_mut()?
        .get_mut(lane.part as usize)?;
    match lane.path.as_str() {
        "text" => string_field(part, "text"),
        "code" => part
            .get_mut("executableCode")
            .and_then(|code| string_field(code, "code")),
        "output" => part
            .get_mut("codeExecutionResult")
            .and_then(|result| string_field(result, "output")),
        other => {
            let (owner, rest) = if let Some(rest) = other.strip_prefix("args.") {
                (part.pointer_mut("/functionCall/args")?, rest)
            } else {
                let rest = other.strip_prefix("response.")?;
                (part.pointer_mut("/functionResponse/response")?, rest)
            };
            descend_string(owner, rest)
        }
    }
}

fn string_field<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut String> {
    match value.get_mut(key)? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

fn descend_string<'a>(value: &'a mut Value, path: &str) -> Option<&'a mut String> {
    let (head, tail) = match path.split_once('.') {
        Some((head, tail)) => (head, Some(tail)),
        None => (path, None),
    };
    let child = if let Ok(index) = head.parse::<usize>() {
        value.as_array_mut()?.get_mut(index)?
    } else {
        value.as_object_mut()?.get_mut(head)?
    };
    match tail {
        Some(tail) => descend_string(child, tail),
        None => match child {
            Value::String(text) => Some(text),
            _ => None,
        },
    }
}

pub fn placeholder_ranges(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((_, len)) = token_at(text, i) {
            ranges.push((i, i + len));
            i += len;
            continue;
        }
        i += 1;
    }
    ranges
}

pub fn json_escape(value: &str) -> String {
    match serde_json::to_string(value) {
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_string(),
        _ => value.to_string(),
    }
}

fn restore_with_hold(
    input: &str,
    map: &HashMap<String, String>,
    json_escape_replacements: bool,
) -> (String, String, usize, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut restored = 0;
    let mut unknown = 0;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            match input[i..].find('@') {
                Some(rel) => {
                    out.push_str(&input[i..i + rel]);
                    i += rel;
                }
                None => {
                    out.push_str(&input[i..]);
                    break;
                }
            }
            continue;
        }
        if let Some((key, len)) = token_at(input, i) {
            let raw = &input[i..i + len];
            if let Some(original) = map.get(&key) {
                if json_escape_replacements {
                    out.push_str(&json_escape(original));
                } else {
                    out.push_str(original);
                }
                restored += 1;
            } else {
                out.push_str(raw);
                unknown += 1;
            }
            i += len;
            continue;
        }
        if let Some(len) = malformed_token_len(input, i) {
            out.push_str(&input[i..i + len]);
            unknown += 1;
            i += len;
            continue;
        }
        if is_incomplete_prefix(&input[i..]) {
            return (out, input[i..].to_string(), restored, unknown);
        }
        out.push('@');
        i += 1;
    }
    (out, String::new(), restored, unknown)
}

/// Keyed tokens are 16 hex digits. Legacy tokens are 8. The key is lowercase.
fn token_at(input: &str, i: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if i + 5 > bytes.len() || &bytes[i..i + 5] != b"@@sv:" {
        return None;
    }
    for hex_len in [16usize, 8usize] {
        let total = 5 + hex_len + 2;
        if i + total > bytes.len() {
            continue;
        }
        if &bytes[i + 5 + hex_len..i + total] != b"@@" {
            continue;
        }
        let hex = &bytes[i + 5..i + 5 + hex_len];
        if !hex.iter().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let mut owned = hex.to_vec();
        for byte in &mut owned {
            *byte = byte.to_ascii_lowercase();
        }
        let hex = std::str::from_utf8(&owned).ok()?;
        return Some((format!("@@sv:{hex}@@"), total));
    }
    None
}

/// `@@sv:` + hex + `@@` whose hex length is neither 8 nor 16.
fn malformed_token_len(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if i + 7 > bytes.len() || &bytes[i..i + 5] != b"@@sv:" {
        return None;
    }
    let mut hex_len = 0usize;
    while i + 5 + hex_len < bytes.len()
        && hex_len < 64
        && bytes[i + 5 + hex_len].is_ascii_hexdigit()
    {
        hex_len += 1;
    }
    if hex_len == 0 || hex_len == 8 || hex_len == 16 {
        return None;
    }
    if i + 5 + hex_len + 2 <= bytes.len() && &bytes[i + 5 + hex_len..i + 5 + hex_len + 2] == b"@@" {
        return Some(5 + hex_len + 2);
    }
    None
}

fn is_incomplete_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() >= TOKEN_LEN {
        return false;
    }
    let head = b"@@sv:";
    if bytes.len() <= head.len() {
        return head.starts_with(bytes);
    }
    if &bytes[..5] != b"@@sv:" {
        return false;
    }
    let rest = &bytes[5..];
    if rest.iter().all(|byte| byte.is_ascii_hexdigit()) && rest.len() <= 16 {
        return true;
    }
    let hex_len = rest
        .iter()
        .take_while(|byte| byte.is_ascii_hexdigit())
        .count();
    (hex_len == 8 || hex_len == 16) && rest.len() == hex_len + 1 && rest[hex_len] == b'@'
}

fn drain_valid_utf8(pending: &mut Vec<u8>) -> String {
    let mut decoded = String::new();
    loop {
        if pending.is_empty() {
            break;
        }
        match std::str::from_utf8(pending) {
            Ok(text) => {
                decoded.push_str(text);
                pending.clear();
                break;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&pending[..valid]) {
                        decoded.push_str(text);
                    }
                    pending.drain(..valid);
                }
                match err.error_len() {
                    None => break,
                    Some(0) => break,
                    Some(len) => {
                        decoded.push('\u{FFFD}');
                        let drop_n = len.min(pending.len());
                        if drop_n == 0 {
                            break;
                        }
                        pending.drain(..drop_n);
                    }
                }
            }
        }
    }
    decoded
}

/// Restores placeholders in a server-sent event stream.
///
/// HTTP chunks and SSE events are buffered until a full event is available.
/// Argument and text deltas are restored per logical stream, so a placeholder
/// split across two deltas of the same tool call (or the same text block) comes
/// back as the original value. A non-SSE body falls back to [`ByteRestorer`].
pub struct SseRestorer {
    map: HashMap<String, String>,
    json_escape: bool,
    buffer: Vec<u8>,
    mode: Mode,
    lanes: HashMap<StreamId, Lane>,
    extra_restored: usize,
    extra_unknown: usize,
    raw: Option<ByteRestorer>,
}

struct Lane {
    restorer: StreamRestorer,
    sse_event: Option<String>,
    item_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Detect,
    Sse,
    Raw,
}

enum Probe {
    NeedMore,
    Sse,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum StreamId {
    ChatContent {
        choice: u64,
    },
    ChatRefusal {
        choice: u64,
    },
    // Kept so a future lane can flush them. These streams are not restored:
    // the request walker forwards them unchanged, so the response must too.
    #[allow(dead_code)]
    ChatReasoning {
        choice: u64,
    },
    ChatToolArgs {
        choice: u64,
        tool: u64,
    },
    #[allow(dead_code)]
    ChatToolName {
        choice: u64,
        tool: u64,
    },
    Response {
        kind: String,
        output: u64,
        content: u64,
    },
    Anthropic {
        index: u64,
        field: AnthropicField,
    },
    Gemini {
        candidate: u64,
        part: u64,
        path: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AnthropicField {
    Text,
    PartialJson,
    #[allow(dead_code)]
    Thinking,
}

struct ParsedEvent {
    event_name: Option<String>,
    others: Vec<String>,
    data: String,
}

impl SseRestorer {
    pub fn new(map: HashMap<String, String>, json_escape: bool) -> Self {
        Self {
            map,
            json_escape,
            buffer: Vec::new(),
            mode: Mode::Detect,
            lanes: HashMap::new(),
            extra_restored: 0,
            extra_unknown: 0,
            raw: None,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> String {
        if matches!(self.mode, Mode::Raw) {
            return self.raw_mut().push(chunk);
        }
        if chunk.is_empty() {
            return String::new();
        }
        self.buffer.extend_from_slice(chunk);
        if matches!(self.mode, Mode::Detect) {
            match probe(&self.buffer) {
                Probe::NeedMore => return String::new(),
                Probe::Raw => {
                    self.mode = Mode::Raw;
                    let buffered = std::mem::take(&mut self.buffer);
                    return self.raw_mut().push(&buffered);
                }
                Probe::Sse => {
                    self.mode = Mode::Sse;
                    strip_leading_bom(&mut self.buffer);
                }
            }
        }
        self.drain_events()
    }

    pub fn finish(&mut self) -> String {
        match self.mode {
            Mode::Raw => self.raw_mut().finish(),
            Mode::Detect => {
                let buffered = std::mem::take(&mut self.buffer);
                self.mode = Mode::Raw;
                let mut out = self.raw_mut().push(&buffered);
                out.push_str(&self.raw_mut().finish());
                out
            }
            Mode::Sse => {
                let mut out = String::new();
                let rest = std::mem::take(&mut self.buffer);
                if !rest.is_empty() {
                    let text = String::from_utf8_lossy(&rest);
                    out.push_str(&self.rewrite_event(&text));
                }
                out.push_str(&self.flush_all());
                out
            }
        }
    }

    pub fn restored(&self) -> usize {
        let lanes = self
            .lanes
            .values()
            .map(|lane| lane.restorer.restored())
            .sum::<usize>();
        let raw = self.raw.as_ref().map(ByteRestorer::restored).unwrap_or(0);
        self.extra_restored + lanes + raw
    }

    pub fn unknown(&self) -> usize {
        // Complete tokens are counted while the JSON is walked. Lane counters
        // would count those same tokens again, so only a fragment still held
        // when the stream ends is added here.
        let carried = self
            .lanes
            .values()
            .map(|lane| lane.restorer.carry_unknown())
            .sum::<usize>();
        let raw = self.raw.as_ref().map(ByteRestorer::unknown).unwrap_or(0);
        self.extra_unknown + carried + raw
    }

    fn raw_mut(&mut self) -> &mut ByteRestorer {
        if self.raw.is_none() {
            self.raw = Some(ByteRestorer::new(self.map.clone(), self.json_escape));
        }
        self.raw.as_mut().expect("raw restorer")
    }

    fn drain_events(&mut self) -> String {
        let mut out = String::new();
        while let Some((end, sep)) = find_event_sep(&self.buffer) {
            let event: Vec<u8> = self.buffer.drain(..end).collect();
            self.buffer.drain(..sep);
            let text = String::from_utf8_lossy(&event);
            out.push_str(&self.rewrite_event(&text));
        }
        out
    }

    fn rewrite_event(&mut self, event: &str) -> String {
        let parsed = parse_event(event);
        if parsed.data.trim() == "[DONE]" {
            let flushed = self.flush_all();
            return flushed + &render_event(&parsed, "[DONE]");
        }
        if parsed.data.is_empty() {
            return render_raw_event(event);
        }
        let Ok(mut value) = serde_json::from_str::<Value>(&parsed.data) else {
            let (text, count, unknown) =
                restore_in_string(&parsed.data, &self.map, self.json_escape);
            self.extra_restored += count;
            self.extra_unknown += unknown;
            return render_event(&parsed, &text);
        };
        let prefixes = self.restore_value(&mut value, parsed.event_name.as_deref());
        match serde_json::to_string(&value) {
            Ok(data) => prefixes + &render_event(&parsed, &data),
            Err(_) => prefixes + &render_event(&parsed, &parsed.data),
        }
    }

    fn restore_value(&mut self, value: &mut Value, sse_event: Option<&str>) -> String {
        let prefixes = if gemini_shaped(value) {
            self.restore_gemini_sse(value, sse_event)
        } else if value.get("choices").is_some() {
            self.restore_chat(value, sse_event)
        } else if let Some(kind) = value
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            self.restore_typed(value, &kind, sse_event)
        } else {
            String::new()
        };
        let mut walk = Walk::default();
        restore_tree(value, &self.map, None, &mut walk);
        self.extra_restored += walk.restored;
        self.extra_unknown += walk.unknown;
        prefixes
    }

    fn restore_typed(&mut self, value: &mut Value, kind: &str, sse_event: Option<&str>) -> String {
        if kind == "content_block_delta" {
            self.restore_anthropic_delta(value, sse_event);
            return String::new();
        }
        if kind == "content_block_stop" {
            let index = json_u64(value, "index").unwrap_or(0);
            return self.flush_anthropic(index);
        }
        if kind == "message_stop" {
            return self.flush_where(|id| matches!(id, StreamId::Anthropic { .. }));
        }
        if is_response_delta(kind) {
            if !sealed_delta(kind) {
                self.restore_response_delta(value, kind, sse_event);
            }
            return String::new();
        }
        if kind == "response.output_item.done" {
            let output = json_u64(value, "output_index").unwrap_or(0);
            return self.flush_response_output(output);
        }
        if kind == "response.content_part.done" {
            let output = json_u64(value, "output_index").unwrap_or(0);
            let content = json_u64(value, "content_index");
            return self.flush_response_output_content(output, content);
        }
        if let Some(stem) = kind.strip_suffix(".done") {
            let delta_kind = format!("{stem}.delta");
            let output = json_u64(value, "output_index").unwrap_or(0);
            let content = json_u64(value, "content_index");
            return self.flush_response_kind(&delta_kind, output, content);
        }
        if matches!(
            kind,
            "response.completed" | "response.failed" | "response.incomplete"
        ) {
            return self.flush_where(|id| matches!(id, StreamId::Response { .. }));
        }
        String::new()
    }

    fn restore_gemini_sse(&mut self, value: &mut Value, sse_event: Option<&str>) -> String {
        let event = sse_event.map(str::to_string);
        restore_gemini_document(value, &mut |candidate, part, path, text, closing| {
            self.push_lane(
                StreamId::Gemini {
                    candidate,
                    part,
                    path: path.to_string(),
                },
                text,
                event.as_deref(),
                None,
                closing,
            )
        });
        String::new()
    }

    fn restore_chat(&mut self, value: &mut Value, sse_event: Option<&str>) -> String {
        let mut finishing = Vec::new();
        if let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices {
                let index = json_u64(choice, "index").unwrap_or(0);
                let closes = choice
                    .get("finish_reason")
                    .is_some_and(|reason| !reason.is_null());
                if let Some(delta) = choice.get_mut("delta") {
                    self.restore_chat_delta(delta, index, closes, sse_event);
                }
                if closes {
                    finishing.push(index);
                }
            }
        }
        let mut out = String::new();
        for index in finishing {
            out.push_str(&self.flush_chat(index));
        }
        out
    }

    fn restore_chat_delta(
        &mut self,
        delta: &mut Value,
        choice: u64,
        closing: bool,
        sse_event: Option<&str>,
    ) {
        for (field, id) in [
            ("content", StreamId::ChatContent { choice }),
            ("refusal", StreamId::ChatRefusal { choice }),
        ] {
            if let Some(fragment) = take_string(delta, field) {
                let emit = self.push_lane(id, &fragment, sse_event, None, closing);
                set_string(delta, field, emit);
            }
        }
        let Some(calls) = delta.get_mut("tool_calls").and_then(Value::as_array_mut) else {
            return;
        };
        for (position, call) in calls.iter_mut().enumerate() {
            let tool = json_u64(call, "index").unwrap_or(position as u64);
            let Some(function) = call.get_mut("function") else {
                continue;
            };
            if let Some(fragment) = take_string(function, "arguments") {
                let emit = self.push_lane(
                    StreamId::ChatToolArgs { choice, tool },
                    &fragment,
                    sse_event,
                    None,
                    closing,
                );
                set_string(function, "arguments", emit);
            }
        }
    }

    fn restore_anthropic_delta(&mut self, value: &mut Value, sse_event: Option<&str>) {
        let index = json_u64(value, "index").unwrap_or(0);
        let Some(delta) = value.get_mut("delta") else {
            return;
        };
        let kind = delta
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (field_name, field) = match kind.as_str() {
            "text_delta" => ("text", AnthropicField::Text),
            "input_json_delta" => ("partial_json", AnthropicField::PartialJson),
            // thinking_delta stays byte-identical. The signature covers those
            // bytes, and the client echoes the block on the next turn.
            "thinking_delta" => return,
            _ => return,
        };
        if let Some(fragment) = take_string(delta, field_name) {
            let emit = self.push_lane(
                StreamId::Anthropic { index, field },
                &fragment,
                sse_event,
                None,
                false,
            );
            set_string(delta, field_name, emit);
        }
    }

    fn restore_response_delta(&mut self, value: &mut Value, kind: &str, sse_event: Option<&str>) {
        let output = json_u64(value, "output_index").unwrap_or(0);
        let content = json_u64(value, "content_index").unwrap_or(0);
        let item_id = value
            .get("item_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(fragment) = take_string(value, "delta") {
            let emit = self.push_lane(
                StreamId::Response {
                    kind: kind.to_string(),
                    output,
                    content,
                },
                &fragment,
                sse_event,
                item_id,
                false,
            );
            set_string(value, "delta", emit);
        }
    }

    fn push_lane(
        &mut self,
        id: StreamId,
        fragment: &str,
        sse_event: Option<&str>,
        item_id: Option<String>,
        closing: bool,
    ) -> String {
        if !self.lanes.contains_key(&id) {
            let escape = lane_escapes(&id);
            self.lanes.insert(
                id.clone(),
                Lane {
                    restorer: StreamRestorer::new(self.map.clone(), escape),
                    sse_event: None,
                    item_id: None,
                },
            );
        }
        let Some(lane) = self.lanes.get_mut(&id) else {
            return fragment.to_string();
        };
        if let Some(name) = sse_event {
            lane.sse_event = Some(name.to_string());
        }
        if item_id.is_some() {
            lane.item_id = item_id;
        }
        let mut emit = lane.restorer.push(fragment);
        if closing {
            emit.push_str(&lane.restorer.finish());
        }
        emit
    }

    fn flush_chat(&mut self, choice: u64) -> String {
        self.flush_where(|id| match id {
            StreamId::ChatContent { choice: found }
            | StreamId::ChatRefusal { choice: found }
            | StreamId::ChatReasoning { choice: found }
            | StreamId::ChatToolArgs { choice: found, .. }
            | StreamId::ChatToolName { choice: found, .. } => *found == choice,
            StreamId::Response { .. } | StreamId::Anthropic { .. } | StreamId::Gemini { .. } => {
                false
            }
        })
    }

    fn flush_anthropic(&mut self, index: u64) -> String {
        self.flush_where(
            |id| matches!(id, StreamId::Anthropic { index: found, .. } if *found == index),
        )
    }

    fn flush_response_output(&mut self, output: u64) -> String {
        self.flush_where(
            |id| matches!(id, StreamId::Response { output: found, .. } if *found == output),
        )
    }

    fn flush_response_output_content(&mut self, output: u64, content: Option<u64>) -> String {
        self.flush_where(|id| match id {
            StreamId::Response {
                output: found_output,
                content: found_content,
                ..
            } => *found_output == output && content.is_none_or(|want| *found_content == want),
            _ => false,
        })
    }

    fn flush_response_kind(&mut self, kind: &str, output: u64, content: Option<u64>) -> String {
        self.flush_where(|id| match id {
            StreamId::Response {
                kind: found_kind,
                output: found_output,
                content: found_content,
            } => {
                found_kind == kind
                    && *found_output == output
                    && content.is_none_or(|want| *found_content == want)
            }
            _ => false,
        })
    }

    fn flush_all(&mut self) -> String {
        self.flush_where(|_| true)
    }

    fn flush_where(&mut self, mut pred: impl FnMut(&StreamId) -> bool) -> String {
        let mut keys: Vec<StreamId> = self.lanes.keys().filter(|id| pred(id)).cloned().collect();
        keys.sort();
        let mut out = String::new();
        for key in keys {
            let Some(lane) = self.lanes.get_mut(&key) else {
                continue;
            };
            let tail = lane.restorer.finish();
            if tail.is_empty() {
                continue;
            }
            out.push_str(&continuation_frame(
                &key,
                &tail,
                lane.sse_event.as_deref(),
                lane.item_id.as_deref(),
            ));
        }
        out
    }
}

fn lane_escapes(id: &StreamId) -> bool {
    match id {
        StreamId::ChatToolArgs { .. } => true,
        StreamId::ChatContent { .. }
        | StreamId::ChatRefusal { .. }
        | StreamId::ChatReasoning { .. }
        | StreamId::ChatToolName { .. } => false,
        StreamId::Anthropic { field, .. } => matches!(field, AnthropicField::PartialJson),
        StreamId::Response { kind, .. } => kind.contains("arguments"),
        StreamId::Gemini { .. } => false,
    }
}

fn is_response_delta(kind: &str) -> bool {
    kind.starts_with("response.") && kind.ends_with(".delta")
}

fn continuation_frame(
    id: &StreamId,
    tail: &str,
    sse_event: Option<&str>,
    item_id: Option<&str>,
) -> String {
    let (event_name, value) = match id {
        StreamId::ChatContent { choice } => (
            sse_event.map(str::to_string),
            serde_json::json!({
                "choices": [{"index": choice, "delta": {"content": tail}}]
            }),
        ),
        StreamId::ChatRefusal { choice } => (
            sse_event.map(str::to_string),
            serde_json::json!({
                "choices": [{"index": choice, "delta": {"refusal": tail}}]
            }),
        ),
        StreamId::ChatReasoning { choice } => (
            sse_event.map(str::to_string),
            serde_json::json!({
                "choices": [{"index": choice, "delta": {"reasoning_content": tail}}]
            }),
        ),
        StreamId::ChatToolArgs { choice, tool } => (
            sse_event.map(str::to_string),
            serde_json::json!({
                "choices": [{
                    "index": choice,
                    "delta": {"tool_calls": [{"index": tool, "function": {"arguments": tail}}]}
                }]
            }),
        ),
        StreamId::ChatToolName { choice, tool } => (
            sse_event.map(str::to_string),
            serde_json::json!({
                "choices": [{
                    "index": choice,
                    "delta": {"tool_calls": [{"index": tool, "function": {"name": tail}}]}
                }]
            }),
        ),
        StreamId::Response {
            kind,
            output,
            content,
        } => {
            let mut fields = serde_json::Map::new();
            fields.insert("type".to_string(), Value::String(kind.clone()));
            fields.insert("output_index".to_string(), serde_json::json!(output));
            if !kind.contains("arguments") {
                fields.insert("content_index".to_string(), serde_json::json!(content));
            }
            if let Some(item_id) = item_id {
                fields.insert("item_id".to_string(), Value::String(item_id.to_string()));
            }
            fields.insert("delta".to_string(), Value::String(tail.to_string()));
            (sse_event.map(str::to_string), Value::Object(fields))
        }
        StreamId::Gemini {
            candidate,
            part,
            path,
        } => (
            sse_event.map(str::to_string),
            gemini_continuation(*candidate, *part, path, tail),
        ),
        StreamId::Anthropic { index, field } => {
            let delta = match field {
                AnthropicField::Text => serde_json::json!({"type": "text_delta", "text": tail}),
                AnthropicField::PartialJson => {
                    serde_json::json!({"type": "input_json_delta", "partial_json": tail})
                }
                AnthropicField::Thinking => {
                    serde_json::json!({"type": "thinking_delta", "thinking": tail})
                }
            };
            (
                Some(sse_event.unwrap_or("content_block_delta").to_string()),
                serde_json::json!({
                    "type": "content_block_delta",
                    "index": index,
                    "delta": delta
                }),
            )
        }
    };
    let data = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    let parsed = ParsedEvent {
        event_name,
        others: Vec::new(),
        data,
    };
    render_event(&parsed, &parsed.data)
}

#[derive(Default)]
struct Walk {
    restored: usize,
    unknown: usize,
}

fn restore_tree(
    value: &mut Value,
    map: &HashMap<String, String>,
    parent_type: Option<&str>,
    walk: &mut Walk,
) {
    match value {
        Value::Array(items) => {
            for item in items {
                restore_tree(item, map, parent_type, walk);
            }
        }
        Value::Object(fields) => {
            let ty = fields
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_string);
            if ty.as_deref().is_some_and(sealed_response_type) {
                walk.unknown += count_unknown_value(value, map);
                return;
            }
            let seals_text = fields.contains_key("thoughtSignature")
                || fields.contains_key("thought_signature")
                || fields.get("thought").and_then(Value::as_bool) == Some(true);
            let keys: Vec<String> = fields.keys().cloned().collect();
            for key in keys {
                if key == "text" && seals_text {
                    if let Some(child) = fields.get(&key) {
                        walk.unknown += count_unknown_value(child, map);
                    }
                    continue;
                }
                if sealed_response_key(ty.as_deref().or(parent_type), &key) {
                    if let Some(child) = fields.get(&key) {
                        walk.unknown += count_unknown_value(child, map);
                    }
                    continue;
                }
                let Some(child) = fields.get_mut(&key) else {
                    continue;
                };
                if let Value::String(text) = child {
                    let escape = key == "arguments" || key == "partial_json";
                    let (restored, found, unknown) = restore_in_string(text, map, escape);
                    walk.restored += found;
                    walk.unknown += unknown;
                    if restored != *text {
                        *text = restored;
                    }
                } else {
                    restore_tree(child, map, ty.as_deref(), walk);
                }
            }
        }
        Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Objects the request walker does not redact, so a restored secret would be
/// echoed upstream on the next turn.
fn sealed_response_type(ty: &str) -> bool {
    // Compaction content is signed. Restoring a placeholder inside it would
    // hand the client the real term, and the next thinking block can quote it.
    matches!(ty, "thinking" | "redacted_thinking" | "compaction")
}

fn sealed_delta(kind: &str) -> bool {
    let kind = kind.to_ascii_lowercase();
    kind.contains("reasoning")
        || kind.contains("encrypted")
        || kind.contains("thinking")
        || kind.contains("citation")
}

fn sealed_response_key(parent_type: Option<&str>, key: &str) -> bool {
    match key {
        "signature" | "thoughtSignature" | "thought_signature" | "encrypted_content"
        | "reasoning_content" | "citations" | "thinking" | "summary" | "metadata"
        | "mcp_servers" | "name" | "id" | "role" | "type" | "model" | "tool_use_id"
        | "tool_call_id" | "call_id" => true,
        "data" if parent_type == Some("redacted_thinking") => true,
        "input" if parent_type.is_some_and(server_tool_input) => true,
        "delta" if parent_type.is_some_and(sealed_delta) => true,
        _ => false,
    }
}

fn server_tool_input(ty: &str) -> bool {
    ty == "server_tool_use" || (ty.ends_with("_tool_use") && ty != "tool_use")
}

fn count_unknown_value(value: &Value, map: &HashMap<String, String>) -> usize {
    match value {
        Value::String(text) => count_unknown_tokens(text, map),
        Value::Array(items) => items
            .iter()
            .map(|item| count_unknown_value(item, map))
            .sum(),
        Value::Object(fields) => fields
            .values()
            .map(|child| count_unknown_value(child, map))
            .sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn count_unknown_tokens(text: &str, map: &HashMap<String, String>) -> usize {
    let (_, _, _, unknown) = restore_with_hold(text, map, false);
    // A trailing fragment is not restored. Count it when it looks like a token.
    let trailing = if text.contains("@@sv:") {
        let bytes = text.as_bytes();
        let mut unknown = unknown;
        if let Some(start) = text.rfind("@@sv:") {
            if token_at(text, start).is_none() && malformed_token_len(text, start).is_none() {
                let rest = &bytes[start..];
                if !rest.ends_with(b"@@") {
                    unknown += 1;
                }
            }
        }
        unknown
    } else {
        unknown
    };
    trailing
}

fn restore_in_string(
    text: &str,
    map: &HashMap<String, String>,
    json_escape_replacements: bool,
) -> (String, usize, usize) {
    let (mut emit, hold, count, unknown) = restore_with_hold(text, map, json_escape_replacements);
    let unknown = if hold.contains("@@sv:") {
        unknown + 1
    } else {
        unknown
    };
    emit.push_str(&hold);
    (emit, count, unknown)
}

fn take_string(value: &mut Value, field: &str) -> Option<String> {
    let slot = value.get_mut(field)?;
    match slot {
        Value::String(text) => Some(std::mem::take(text)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            None
        }
    }
}

fn set_string(value: &mut Value, field: &str, text: String) {
    if let Some(slot) = value.get_mut(field) {
        *slot = Value::String(text);
    }
}

fn json_u64(value: &Value, field: &str) -> Option<u64> {
    value.get(field).and_then(Value::as_u64)
}

const SSE_FIELDS: &[&[u8]] = &[b"data:", b"event:", b"id:", b"retry:"];
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

fn probe(buf: &[u8]) -> Probe {
    let trimmed = trim_ascii_start(buf);
    if trimmed.is_empty() {
        return Probe::NeedMore;
    }
    if trimmed.starts_with(UTF8_BOM) {
        return probe_fields(&trimmed[UTF8_BOM.len()..]);
    }
    // A one-byte chunk of the BOM must not be classified as a raw body.
    if UTF8_BOM.starts_with(trimmed) {
        return Probe::NeedMore;
    }
    probe_fields(trimmed)
}

fn probe_fields(trimmed: &[u8]) -> Probe {
    if trimmed.is_empty() {
        return Probe::NeedMore;
    }
    if trimmed.starts_with(b":") || SSE_FIELDS.iter().any(|field| trimmed.starts_with(field)) {
        return Probe::Sse;
    }
    if SSE_FIELDS.iter().any(|field| field.starts_with(trimmed)) {
        return Probe::NeedMore;
    }
    Probe::Raw
}

fn strip_leading_bom(buf: &mut Vec<u8>) {
    let skipped = buf.len() - trim_ascii_start(buf).len();
    let rest = &buf[skipped..];
    if rest.starts_with(UTF8_BOM) {
        buf.drain(skipped..skipped + 3);
    }
}

fn trim_ascii_start(buf: &[u8]) -> &[u8] {
    let mut index = 0;
    while index < buf.len() && matches!(buf[index], b' ' | b'\t' | b'\r' | b'\n') {
        index += 1;
    }
    &buf[index..]
}

/// A blank line ends an event. Line endings are `\n`, `\r\n`, or a lone `\r`.
/// A trailing `\r` with no following byte waits, because it may be the start
/// of `\r\n`.
fn find_event_sep(buf: &[u8]) -> Option<(usize, usize)> {
    let mut index = 0;
    let mut line_start = 0;
    while index < buf.len() {
        if buf[index] == b'\r' && index + 1 == buf.len() {
            return None;
        }
        let break_len = if buf[index] == b'\n' {
            1
        } else if buf[index] == b'\r' && buf.get(index + 1) == Some(&b'\n') {
            2
        } else if buf[index] == b'\r' {
            1
        } else {
            0
        };
        if break_len == 0 {
            index += 1;
            continue;
        }
        if index == line_start {
            return Some((index, break_len));
        }
        index += break_len;
        line_start = index;
    }
    None
}

fn parse_event(event: &str) -> ParsedEvent {
    let mut event_name = None;
    let mut others = Vec::new();
    let mut data_lines = Vec::new();
    for line in event.split(['\n', '\r']) {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("event:") {
            event_name = Some(rest.trim_start().to_string());
        } else {
            others.push(line.to_string());
        }
    }
    ParsedEvent {
        event_name,
        others,
        data: data_lines.join("\n"),
    }
}

fn render_event(parsed: &ParsedEvent, data: &str) -> String {
    let mut out = String::new();
    if let Some(name) = &parsed.event_name {
        out.push_str("event: ");
        out.push_str(name);
        out.push('\n');
    }
    for line in &parsed.others {
        out.push_str(line);
        out.push('\n');
    }
    if data.is_empty() {
        out.push('\n');
        return out;
    }
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out
}

fn render_raw_event(event: &str) -> String {
    let mut out = event.trim_end_matches(['\r', '\n']).to_string();
    if out.is_empty() {
        return String::new();
    }
    out.push_str("\n\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::category::Category;
    use crate::vault::Vault;

    fn sample() -> (HashMap<String, String>, String, String) {
        let mut vault = Vault::ephemeral();
        let function = vault
            .assign("aurora_rcc_enable_pll", Category::Function, None)
            .unwrap();
        let secret = vault
            .assign(
                "AKIAIOSFODNN7EXAMPLE",
                Category::Secret,
                Some("aws-access-key-id".into()),
            )
            .unwrap();
        let text = format!("alpha {function} see @@ notes {secret} omega é @");
        let expected =
            "alpha aurora_rcc_enable_pll see @@ notes AKIAIOSFODNN7EXAMPLE omega é @".to_string();
        (vault.restore_map(), text, expected)
    }

    #[test]
    fn every_byte_split_round_trips() {
        let (map, text, expected) = sample();
        let bytes = text.as_bytes();
        for split in 0..=bytes.len() {
            let mut restorer = ByteRestorer::new(map.clone(), false);
            let mut out = restorer.push(&bytes[..split]);
            out.push_str(&restorer.push(&bytes[split..]));
            out.push_str(&restorer.finish());
            assert_eq!(out, expected, "split at {split}");
        }
    }

    #[test]
    fn every_window_round_trips() {
        let (map, text, expected) = sample();
        let bytes = text.as_bytes();
        for window in 1..12 {
            let mut restorer = ByteRestorer::new(map.clone(), false);
            let mut out = String::new();
            let mut index = 0;
            while index < bytes.len() {
                let end = (index + window).min(bytes.len());
                out.push_str(&restorer.push(&bytes[index..end]));
                index = end;
            }
            out.push_str(&restorer.finish());
            assert_eq!(out, expected, "window {window}");
        }
    }

    #[test]
    fn adjacent_placeholders_restore() {
        let (map, _, _) = sample();
        let mut vault = Vault::ephemeral();
        let a = vault
            .assign("aurora_rcc_enable_pll", Category::Function, None)
            .unwrap();
        let b = vault
            .assign("AURORA_RCC_CTRL_REG", Category::Register, None)
            .unwrap();
        let mut map = map;
        map.insert(a.clone(), "aurora_rcc_enable_pll".to_string());
        map.insert(b.clone(), "AURORA_RCC_CTRL_REG".to_string());
        let text = format!("{a}{b}");
        let mut restorer = ByteRestorer::new(map, false);
        let mut out = String::new();
        for byte in text.as_bytes() {
            out.push_str(&restorer.push(&[*byte]));
        }
        out.push_str(&restorer.finish());
        assert_eq!(out, "aurora_rcc_enable_pllAURORA_RCC_CTRL_REG");
    }

    #[test]
    fn json_escape_survives_a_split_inside_the_token() {
        let mut vault = Vault::ephemeral();
        let token = vault
            .assign("p@ss\"word12", Category::Secret, Some("literal".into()))
            .unwrap();
        let map = vault.restore_map();
        let bytes = token.as_bytes();
        let mut restorer = ByteRestorer::new(map, true);
        let mut out = restorer.push(&bytes[..6]);
        out.push_str(&restorer.push(&bytes[6..]));
        out.push_str(&restorer.finish());
        assert_eq!(out, r#"p@ss\"word12"#);
        assert_eq!(restorer.restored(), 1);
    }

    #[test]
    fn unknown_token_is_left_in_place() {
        let map = HashMap::new();
        let mut restorer = StreamRestorer::new(map, false);
        let out = restorer.push("@@sv:0123abcd@@");
        assert_eq!(out, "@@sv:0123abcd@@");
        assert_eq!(restorer.restored(), 0);
        assert_eq!(restorer.unknown(), 1);
    }

    #[test]
    fn uppercase_hex_matches_the_lowercase_key() {
        let mut vault = Vault::ephemeral();
        let token = vault
            .assign("aurora_rcc_enable_pll", Category::Function, None)
            .unwrap();
        let hex = &token[5..token.len() - 2];
        let upper = token.replace(hex, &hex.to_ascii_uppercase());
        let mut restorer = StreamRestorer::new(vault.restore_map(), false);
        assert_eq!(restorer.push(&upper), "aurora_rcc_enable_pll");
    }

    #[test]
    fn json_escape_quotes_and_newlines() {
        assert_eq!(json_escape("a\"b\\c"), r#"a\"b\\c"#);
        assert_eq!(json_escape("line\n"), r#"line\n"#);
    }

    #[test]
    fn sse_framing_outside_data_and_event_still_restores() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut vault = Vault::ephemeral();
        let placeholder = vault
            .assign(secret, Category::Secret, Some("aws-access-key-id".into()))
            .unwrap();
        let map = vault.restore_map();
        let logical = format!(r#"{{"cmd":"echo {placeholder}"}}"#);
        let (left, right) = logical.split_at(logical.len() / 2);
        let frames = chat_tool_sse(&[(left, right)]);
        for prefix in ["id: 1\n", "retry: 3000\n\n"] {
            let sse = format!("{prefix}{frames}");
            let (body, _) = feed(&map, &sse, 1);
            assert!(!body.contains("@@sv:"), "prefix {prefix:?}: {body}");
            assert!(body.contains(secret), "prefix {prefix:?}: {body}");
        }
        let bommed = format!("\u{feff}{frames}");
        let (body, _) = feed(&map, &bommed, 1);
        assert!(!body.contains("@@sv:"), "{body}");
        assert!(body.contains(secret), "{body}");

        let cr = frames.replace('\n', "\r");
        let (body, _) = feed(&map, &cr, 1);
        assert!(!body.contains("@@sv:"), "{body}");
        assert!(body.contains(secret), "{body}");
    }

    #[test]
    fn sse_splits_restore_across_argument_and_text_deltas() {
        let secret_a = "AKIAIOSFODNN7EXAMPLE";
        let secret_b = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
        let mut vault = Vault::ephemeral();
        let ph_a = vault
            .assign(secret_a, Category::Secret, Some("aws-access-key-id".into()))
            .unwrap();
        let ph_b = vault
            .assign(secret_b, Category::Secret, Some("github-pat".into()))
            .unwrap();
        let map = vault.restore_map();
        let logical_a = format!(r#"{{"cmd":"echo {ph_a}"}}"#);
        let logical_b = format!(r#"{{"cmd":"echo {ph_b}"}}"#);
        let expected_a = format!(r#"{{"cmd":"echo {secret_a}"}}"#);
        let expected_b = format!(r#"{{"cmd":"echo {secret_b}"}}"#);
        assert_eq!(logical_a.len(), logical_b.len());

        for at in 0..=logical_a.len() {
            let (left_a, right_a) = logical_a.split_at(at);
            let other = logical_b.len() - at;
            let (left_b, right_b) = logical_b.split_at(other);
            for window in [1usize, usize::MAX] {
                for shape in ["chat", "anthropic", "responses"] {
                    let single = match shape {
                        "chat" => chat_tool_sse(&[(left_a, right_a)]),
                        "anthropic" => anthropic_tool_sse(&[(left_a, right_a)]),
                        "responses" => responses_tool_sse(&[(left_a, right_a)]),
                        _ => unreachable!(),
                    };
                    let (body, restored) = feed(&map, &single, window);
                    assert!(
                        !body.contains("@@sv:"),
                        "{shape} single at {at} window {window}: {body}"
                    );
                    assert_eq!(
                        joined_args(&body, shape, 0),
                        expected_a,
                        "{shape} single at {at} window {window}"
                    );
                    assert_valid_frames(&body);
                    if shape == "chat" || shape == "anthropic" {
                        assert_eq!(restored, 1, "{shape} double-counted at {at}");
                    } else {
                        assert_eq!(joined_done_args(&body, 0), expected_a);
                        assert!(restored >= 1);
                    }

                    let interleaved = match shape {
                        "chat" => chat_tool_sse(&[(left_a, right_a), (left_b, right_b)]),
                        "anthropic" => anthropic_tool_sse(&[(left_a, right_a), (left_b, right_b)]),
                        "responses" => responses_tool_sse(&[(left_a, right_a), (left_b, right_b)]),
                        _ => unreachable!(),
                    };
                    let (body, _) = feed(&map, &interleaved, window);
                    assert!(
                        !body.contains("@@sv:"),
                        "{shape} interleave at {at} window {window}: {body}"
                    );
                    assert_eq!(joined_args(&body, shape, 0), expected_a);
                    assert_eq!(joined_args(&body, shape, 1), expected_b);
                    assert_valid_frames(&body);
                }
            }
        }
    }

    #[test]
    fn sse_text_deltas_restore_at_every_char_split() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign(secret, Category::Secret, Some("aws-access-key-id".into()))
            .unwrap();
        let map = vault.restore_map();
        let logical = format!("café key {ph} end");
        let expected = format!("café key {secret} end");
        let mut offsets: Vec<usize> = logical.char_indices().map(|(idx, _)| idx).collect();
        offsets.push(logical.len());
        for at in offsets {
            let (left, right) = logical.split_at(at);
            for shape in ["chat", "anthropic", "responses"] {
                let sse = match shape {
                    "chat" => chat_text_sse(left, right),
                    "anthropic" => anthropic_text_sse(left, right),
                    "responses" => responses_text_sse(left, right),
                    _ => unreachable!(),
                };
                let (body, _) = feed(&map, &sse, 1);
                assert!(!body.contains("@@sv:"), "{shape} text at {at}: {body}");
                assert_eq!(joined_text(&body, shape), expected, "{shape} text at {at}");
                assert_valid_frames(&body);
            }
        }
    }

    #[test]
    fn sse_argument_restore_escapes_quotes_and_keeps_text_raw() {
        let secret = "say \"hi\"\\there";
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign(secret, Category::Secret, Some("literal".into()))
            .unwrap();
        let map = vault.restore_map();
        let logical = format!(r#"{{"path":"{ph}"}}"#);
        for at in 0..=logical.len() {
            let (left, right) = logical.split_at(at);
            let (body, _) = feed(&map, &chat_tool_sse(&[(left, right)]), 1);
            assert_valid_frames(&body);
            let joined = joined_args(&body, "chat", 0);
            let parsed: Value = serde_json::from_str(&joined).unwrap_or_else(|err| {
                panic!("arguments are not json at {at}: {err} body {joined}")
            });
            assert_eq!(parsed["path"], secret, "at {at}");
        }
        let text = format!("note {ph} tail");
        let (left, right) = text.split_at(text.find(ph.as_str()).unwrap() + 2);
        let (body, _) = feed(&map, &chat_text_sse(left, right), 3);
        assert_eq!(joined_text(&body, "chat"), format!("note {secret} tail"));
    }

    #[test]
    fn dangling_partial_token_is_flushed_before_done() {
        let map = HashMap::new();
        let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello @\"}}]}\n\ndata: [DONE]\n\n";
        let (body, _) = feed(&map, sse, 2);
        assert_eq!(joined_text(&body, "chat"), "hello @");
        assert!(body.contains("[DONE]"));
        assert_valid_frames(&body);
    }

    #[test]
    fn non_sse_stream_falls_back_to_byte_restore() {
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign("AKIAIOSFODNN7EXAMPLE", Category::Secret, None)
            .unwrap();
        let map = vault.restore_map();
        let text = format!("{{\"content\":\"{ph}\"}}");
        let (body, restored) = feed(&map, &text, 1);
        assert_eq!(body, "{\"content\":\"AKIAIOSFODNN7EXAMPLE\"}");
        assert_eq!(restored, 1);
    }

    #[test]
    fn thinking_delta_split_restores() {
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign("AKIAIOSFODNN7EXAMPLE", Category::Secret, None)
            .unwrap();
        let map = vault.restore_map();
        let logical = format!("think {ph}.");
        let (left, right) = logical.split_at(8);
        let sse = format!(
            "event: content_block_delta\ndata: {}\n\nevent: content_block_delta\ndata: {}\n\nevent: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n",
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":left}}),
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":right}}),
        );
        let (body, _) = feed(&map, &sse, 1);
        let joined = joined_text(&body, "thinking");
        assert_eq!(joined, logical);
        assert!(joined.contains(&ph), "{joined}");
        assert!(!body.contains("AKIAIOSFODNN7EXAMPLE"), "{body}");
    }

    #[test]
    fn passthrough_fields_keep_placeholders_and_free_text_restores() {
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign(
                "zephyrmarkerqq",
                Category::Identifier,
                Some("keyword".into()),
            )
            .unwrap();
        let map = vault.restore_map();
        let message = serde_json::json!({
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "thinking", "thinking": format!("consider {ph}"), "signature": format!("sig-{ph}")},
                {"type": "redacted_thinking", "data": ph},
                {"type": "text", "text": format!("see {ph}"), "citations": [{"cited_text": ph, "title": ph}]},
                {"type": "server_tool_use", "id": "srv", "name": "web_search", "input": {"query": ph}},
                {"type": "tool_use", "id": "tu", "name": "Bash", "input": {"query": ph}},
                {"type": "reasoning", "encrypted_content": ph, "summary": [{"type": "summary_text", "text": ph}], "content": [{"type": "reasoning_text", "text": format!("note {ph}")}]}
            ]
        });
        let raw = serde_json::to_vec(&message).unwrap();
        let (out, restored, unknown) = restore_response_body(&raw, &map, false);
        assert_eq!(unknown, 0, "known placeholders are not unknown");
        let value: Value = serde_json::from_slice(&out).unwrap();
        let content = value["content"].as_array().unwrap();
        assert_eq!(content[0]["thinking"], format!("consider {ph}"));
        assert_eq!(content[0]["signature"], format!("sig-{ph}"));
        assert_eq!(content[1]["data"], ph);
        assert_eq!(content[2]["text"], "see zephyrmarkerqq");
        assert_eq!(content[2]["citations"][0]["cited_text"], ph);
        assert_eq!(content[2]["citations"][0]["title"], ph);
        assert_eq!(content[3]["input"]["query"], ph);
        assert_eq!(content[4]["input"]["query"], "zephyrmarkerqq");
        assert_eq!(content[5]["encrypted_content"], ph);
        assert_eq!(content[5]["summary"][0]["text"], ph);
        assert_eq!(content[5]["content"][0]["text"], "note zephyrmarkerqq");
        assert!(restored >= 3, "{restored}");

        let compaction = serde_json::json!({
            "type": "compaction",
            "content": format!("summary {ph}"),
            "signature": "sig-compaction"
        });
        let (out, _, _) =
            restore_response_body(&serde_json::to_vec(&compaction).unwrap(), &map, false);
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["content"], format!("summary {ph}"));
        assert!(!out
            .windows(b"zephyrmarkerqq".len())
            .any(|window| window == b"zephyrmarkerqq"));
        assert_eq!(value["signature"], "sig-compaction");

        let sse = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"see {ph}\",\"reasoning_content\":\"think {ph}\"}}}}]}}\n\n\
             data: {{\"type\":\"response.output_text.delta\",\"delta\":\"out {ph}\"}}\n\n\
             data: {{\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"sum {ph}\"}}\n\n"
        );
        let (body, _) = feed(&map, &sse, 3);
        assert!(body.contains("see zephyrmarkerqq"), "{body}");
        assert!(body.contains(&format!("think {ph}")), "{body}");
        assert!(!body.contains("think zephyrmarkerqq"), "{body}");
        assert!(body.contains("out zephyrmarkerqq"), "{body}");
        assert!(body.contains(&format!("sum {ph}")), "{body}");
        assert!(!body.contains("sum zephyrmarkerqq"), "{body}");
    }

    #[test]
    fn qvark_placeholder_is_not_restored_in_thinking_or_compaction() {
        let mut vault = Vault::ephemeral();
        let ph = vault
            .assign("qvark", Category::Identifier, Some("keyword".into()))
            .unwrap();
        let map = vault.restore_map();
        let message = serde_json::json!({
            "content": [
                {"type": "thinking", "thinking": format!("consider {ph}"), "signature": "sig"},
                {"type": "redacted_thinking", "data": ph},
                {"type": "compaction", "content": format!("summary {ph}"), "signature": "sig-c"}
            ]
        });
        let (out, _, _) =
            restore_response_body(&serde_json::to_vec(&message).unwrap(), &map, false);
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["content"][0]["thinking"], format!("consider {ph}"));
        assert_eq!(value["content"][1]["data"], ph);
        assert_eq!(value["content"][2]["content"], format!("summary {ph}"));
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("consider qvark"), "{text}");
        assert!(!text.contains("summary qvark"), "{text}");
        let sse = format!(
            "data: {}\n\n",
            serde_json::json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "thinking_delta", "thinking": format!("also {ph}")}
            })
        );
        let (body, _) = feed(&map, &sse, 1);
        assert!(body.contains(&format!("also {ph}")), "{body}");
        assert!(!body.contains("also qvark"), "{body}");
    }

    #[test]
    fn malformed_and_unknown_placeholders_are_counted() {
        let map = HashMap::new();
        let body = br#"{"content":[{"type":"text","text":"@@sv:abcd@@ and @@sv:0123abcd@@"}]}"#;
        let (out, restored, unknown) = restore_response_body(body, &map, false);
        assert_eq!(restored, 0);
        assert_eq!(unknown, 2);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("@@sv:abcd@@"), "{text}");
        assert!(text.contains("@@sv:0123abcd@@"), "{text}");
    }

    fn feed(map: &HashMap<String, String>, sse: &str, window: usize) -> (String, usize) {
        let mut restorer = SseRestorer::new(map.clone(), true);
        let bytes = sse.as_bytes();
        let mut out = String::new();
        let step = window.max(1);
        let mut index = 0;
        while index < bytes.len() {
            let end = (index + step).min(bytes.len());
            out.push_str(&restorer.push(&bytes[index..end]));
            index = end;
        }
        out.push_str(&restorer.finish());
        (out, restorer.restored())
    }

    fn assert_valid_frames(body: &str) {
        assert!(body.ends_with("\n\n") || body.is_empty(), "{body}");
        for block in body.split("\n\n") {
            if block.is_empty() {
                continue;
            }
            let parsed = parse_event(block);
            if parsed.data.trim() == "[DONE]" {
                continue;
            }
            serde_json::from_str::<Value>(&parsed.data)
                .unwrap_or_else(|err| panic!("invalid frame {err}: {block}"));
        }
    }

    fn frames(body: &str) -> Vec<Value> {
        body.split("\n\n")
            .filter(|block| !block.is_empty())
            .filter_map(|block| {
                let parsed = parse_event(block);
                if parsed.data.trim() == "[DONE]" {
                    None
                } else {
                    Some(serde_json::from_str(&parsed.data).unwrap())
                }
            })
            .collect()
    }

    fn chat_tool_sse(tools: &[(&str, &str)]) -> String {
        let mut out = String::new();
        for (index, (left, _)) in tools.iter().enumerate() {
            let payload = serde_json::json!({
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": index,
                            "id": format!("call_{index}"),
                            "type": "function",
                            "function": {"name": "run_terminal_command", "arguments": left}
                        }]
                    }
                }]
            });
            out.push_str("data: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        for (index, (_, right)) in tools.iter().enumerate() {
            let payload = serde_json::json!({
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": index,
                            "function": {"arguments": right}
                        }]
                    }
                }]
            });
            out.push_str("data: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        out.push_str(
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        );
        out.push_str("data: [DONE]\n\n");
        out
    }

    fn anthropic_tool_sse(tools: &[(&str, &str)]) -> String {
        let mut out = String::from(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_test\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n",
        );
        out.push_str("event: ping\ndata: {\"type\":\"ping\"}\n\n");
        for (index, _) in tools.iter().enumerate() {
            let payload = serde_json::json!({
                "type": "content_block_start",
                "index": index,
                "content_block": {
                    "type": "tool_use",
                    "id": format!("toolu_{index}"),
                    "name": "run_terminal_command",
                    "input": {}
                }
            });
            out.push_str("event: content_block_start\ndata: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        for (index, (left, _)) in tools.iter().enumerate() {
            push_anthropic_delta(&mut out, index, "input_json_delta", "partial_json", left);
        }
        for (index, (_, right)) in tools.iter().enumerate() {
            push_anthropic_delta(&mut out, index, "input_json_delta", "partial_json", right);
        }
        for index in 0..tools.len() {
            out.push_str(&format!(
                "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{index}}}\n\n"
            ));
        }
        out.push_str(
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
        );
        out.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        out
    }

    fn push_anthropic_delta(out: &mut String, index: usize, kind: &str, field: &str, text: &str) {
        let mut delta = serde_json::Map::new();
        delta.insert("type".to_string(), Value::String(kind.to_string()));
        delta.insert(field.to_string(), Value::String(text.to_string()));
        let payload = serde_json::json!({
            "type": "content_block_delta",
            "index": index,
            "delta": Value::Object(delta)
        });
        out.push_str("event: content_block_delta\ndata: ");
        out.push_str(&payload.to_string());
        out.push_str("\n\n");
    }

    fn responses_tool_sse(tools: &[(&str, &str)]) -> String {
        let mut out = String::new();
        for (index, _) in tools.iter().enumerate() {
            let payload = serde_json::json!({
                "type": "response.output_item.added",
                "output_index": index,
                "item": {
                    "type": "function_call",
                    "id": format!("fc_{index}"),
                    "call_id": format!("call_{index}"),
                    "name": "run_terminal_command",
                    "arguments": ""
                }
            });
            out.push_str("event: response.output_item.added\ndata: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        for (index, (left, _)) in tools.iter().enumerate() {
            push_response_delta(
                &mut out,
                index,
                "response.function_call_arguments.delta",
                left,
            );
        }
        for (index, (_, right)) in tools.iter().enumerate() {
            push_response_delta(
                &mut out,
                index,
                "response.function_call_arguments.delta",
                right,
            );
        }
        let mut outputs = Vec::new();
        for (index, (left, right)) in tools.iter().enumerate() {
            let full = format!("{left}{right}");
            let done = serde_json::json!({
                "type": "response.function_call_arguments.done",
                "item_id": format!("fc_{index}"),
                "output_index": index,
                "arguments": full
            });
            out.push_str("event: response.function_call_arguments.done\ndata: ");
            out.push_str(&done.to_string());
            out.push_str("\n\n");
            let item = serde_json::json!({
                "type": "function_call",
                "id": format!("fc_{index}"),
                "call_id": format!("call_{index}"),
                "name": "run_terminal_command",
                "arguments": full
            });
            let item_done = serde_json::json!({
                "type": "response.output_item.done",
                "output_index": index,
                "item": item
            });
            out.push_str("event: response.output_item.done\ndata: ");
            out.push_str(&item_done.to_string());
            out.push_str("\n\n");
            outputs.push(item);
        }
        let completed = serde_json::json!({
            "type": "response.completed",
            "response": {"id": "resp_test", "output": outputs}
        });
        out.push_str("event: response.completed\ndata: ");
        out.push_str(&completed.to_string());
        out.push_str("\n\n");
        out
    }

    fn push_response_delta(out: &mut String, index: usize, kind: &str, text: &str) {
        let payload = serde_json::json!({
            "type": kind,
            "item_id": format!("fc_{index}"),
            "output_index": index,
            "delta": text
        });
        out.push_str("event: ");
        out.push_str(kind);
        out.push_str("\ndata: ");
        out.push_str(&payload.to_string());
        out.push_str("\n\n");
    }

    fn chat_text_sse(left: &str, right: &str) -> String {
        let mut out = String::new();
        for part in [left, right] {
            let payload = serde_json::json!({
                "choices": [{"index": 0, "delta": {"content": part}}]
            });
            out.push_str("data: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        out.push_str(
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        );
        out
    }

    fn anthropic_text_sse(left: &str, right: &str) -> String {
        let mut out = String::from(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        );
        push_anthropic_delta(&mut out, 0, "text_delta", "text", left);
        push_anthropic_delta(&mut out, 0, "text_delta", "text", right);
        out.push_str(
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        );
        out
    }

    fn responses_text_sse(left: &str, right: &str) -> String {
        let mut out = String::new();
        for part in [left, right] {
            let payload = serde_json::json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "delta": part
            });
            out.push_str("event: response.output_text.delta\ndata: ");
            out.push_str(&payload.to_string());
            out.push_str("\n\n");
        }
        let full = format!("{left}{right}");
        let done = serde_json::json!({
            "type": "response.output_text.done",
            "item_id": "msg_1",
            "output_index": 0,
            "content_index": 0,
            "text": full
        });
        out.push_str("event: response.output_text.done\ndata: ");
        out.push_str(&done.to_string());
        out.push_str("\n\n");
        out
    }

    fn joined_args(body: &str, shape: &str, index: usize) -> String {
        let mut out = String::new();
        for value in frames(body) {
            match shape {
                "chat" => {
                    let Some(calls) = value
                        .pointer("/choices/0/delta/tool_calls")
                        .and_then(Value::as_array)
                    else {
                        continue;
                    };
                    for call in calls {
                        if call.get("index").and_then(Value::as_u64) != Some(index as u64) {
                            continue;
                        }
                        if let Some(args) =
                            call.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            out.push_str(args);
                        }
                    }
                }
                "anthropic" => {
                    if value.get("index").and_then(Value::as_u64) != Some(index as u64) {
                        continue;
                    }
                    if value.pointer("/delta/type").and_then(Value::as_str)
                        != Some("input_json_delta")
                    {
                        continue;
                    }
                    if let Some(part) = value.pointer("/delta/partial_json").and_then(Value::as_str)
                    {
                        out.push_str(part);
                    }
                }
                "responses" => {
                    if value.get("type").and_then(Value::as_str)
                        != Some("response.function_call_arguments.delta")
                    {
                        continue;
                    }
                    if value.get("output_index").and_then(Value::as_u64) != Some(index as u64) {
                        continue;
                    }
                    if let Some(part) = value.get("delta").and_then(Value::as_str) {
                        out.push_str(part);
                    }
                }
                _ => unreachable!(),
            }
        }
        out
    }

    fn joined_done_args(body: &str, index: usize) -> String {
        for value in frames(body) {
            if value.get("type").and_then(Value::as_str)
                != Some("response.function_call_arguments.done")
            {
                continue;
            }
            if value.get("output_index").and_then(Value::as_u64) != Some(index as u64) {
                continue;
            }
            if let Some(args) = value.get("arguments").and_then(Value::as_str) {
                return args.to_string();
            }
        }
        String::new()
    }

    fn joined_text(body: &str, shape: &str) -> String {
        let mut out = String::new();
        for value in frames(body) {
            match shape {
                "chat" => {
                    if let Some(text) = value
                        .pointer("/choices/0/delta/content")
                        .and_then(Value::as_str)
                    {
                        out.push_str(text);
                    }
                }
                "anthropic" => {
                    if value.pointer("/delta/type").and_then(Value::as_str) == Some("text_delta") {
                        if let Some(text) = value.pointer("/delta/text").and_then(Value::as_str) {
                            out.push_str(text);
                        }
                    }
                }
                "thinking" => {
                    if value.pointer("/delta/type").and_then(Value::as_str)
                        == Some("thinking_delta")
                    {
                        if let Some(text) = value.pointer("/delta/thinking").and_then(Value::as_str)
                        {
                            out.push_str(text);
                        }
                    }
                }
                "responses" => {
                    if value.get("type").and_then(Value::as_str)
                        == Some("response.output_text.delta")
                    {
                        if let Some(text) = value.get("delta").and_then(Value::as_str) {
                            out.push_str(text);
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        out
    }
}
