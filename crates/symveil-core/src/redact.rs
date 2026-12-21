use std::collections::{HashMap, HashSet};

use anyhow::{bail, Result};
use serde_json::Value;
use symveil_detect::aws::boundary_parts;

use crate::binary::{self, BinaryNote};
use crate::category::Category;
use crate::config::{Action, BinaryMode, Mode, RedactSection};
use crate::masker::{Boundary, Candidate, Masker, PRI_SECRET};
use crate::names::NameMasker;
use crate::paths::PathMasker;
use crate::pii::PiiMasker;
use crate::scan::NetworkMasker;
use crate::secrets::SecretMasker;
use crate::stream::{self, placeholder_ranges};
use crate::vault::Vault;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub original: String,
    pub placeholder: String,
    pub category: Category,
    pub rule: Option<String>,
    pub action: Action,
}

struct Span {
    start: usize,
    end: usize,
    priority: u8,
    category: Category,
    rule: Option<String>,
    action: Action,
}

/// Where a JSON value sits in an Anthropic or OpenAI request.
///
/// An API body redacts an allowlist of free-text locations. Every other field
/// is forwarded untouched. A JSON value that is not an API body is a fragment:
/// its strings are still scanned, which is what the labeled-password tests use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    /// Top-level chat, messages, or responses body.
    Request,
    /// JSON that is not an API request. Every string is scanned.
    Fragment,
    /// Free text.
    Text,
    /// Do not rewrite this string. Children of an object are not walked.
    Opaque,
    /// `cache_control`. The subtree stays.
    Frozen,
    /// `tools` array.
    Tools,
    /// One tool definition, including a nested `custom` object.
    Tool,
    /// OpenAI `function` object: name stays, arguments and description do not.
    FunctionSpec,
    /// `messages` array.
    Messages,
    /// Responses `input` array.
    RequestItems,
    /// One message or input item, refined by its `type`.
    RequestItem,
    /// Chat message after refinement.
    Message,
    /// `content` array.
    ContentBlocks,
    /// One content block, refined by its `type`.
    Content,
    /// `type: text`, `input_text`, or `output_text`.
    TextBlock,
    /// `type: document`.
    Document,
    /// `source` on a document or an image. Text, data, and url are scanned.
    DocumentSource,
    /// Anthropic `tool_use`.
    ToolUse,
    /// Anthropic `tool_result`.
    ToolResult,
    /// `tool_use.input` or a tool-result object. String values are redacted.
    ToolInput,
    /// OpenAI `tool_calls` array.
    ToolCalls,
    /// One `tool_calls` item.
    ToolCall,
    /// Responses `function_call`.
    FunctionCall,
    /// Responses `function_call_output`.
    FunctionCallOutput,
    /// JSON Schema object (`input_schema` or `parameters`).
    Schema,
    /// `properties` map. Keys are property names and are not rewritten.
    SchemaProps,
    /// `enum` or `required`. The strings are property names or enum tokens.
    SchemaEnum,
}

fn keeps_string(kind: Node) -> bool {
    !matches!(kind, Node::Text | Node::Fragment | Node::ToolInput)
}

fn learned_symbol_rule(rule: Option<&str>) -> bool {
    rule.is_some_and(|rule| rule.starts_with("learned-symbol-"))
}

/// How a field that is not rewritten is checked.
enum SealPolicy {
    /// Role, type, tool name, schema token. Learned symbols stay. A builtin
    /// secret that is the whole value refuses.
    Identifier,
    /// Thinking text, reasoning summaries, metadata values, MCP command / args
    /// / env, and unknown top-level objects. Any secret or learned symbol refuses.
    Strict,
}

fn seal_policy(path: &str) -> SealPolicy {
    let segs: Vec<&str> = path.split('.').filter(|seg| !seg.is_empty()).collect();
    if segs.is_empty() || is_mcp_identifier(&segs) || is_thinking_config_enum(&segs) {
        return SealPolicy::Identifier;
    }
    if is_thinking_text(&segs)
        || is_summary_path(&segs)
        || is_metadata_value(&segs)
        || is_mcp_free_text(&segs)
        || is_unknown_top_level(&segs)
    {
        SealPolicy::Strict
    } else {
        SealPolicy::Identifier
    }
}

fn is_thinking_text(segs: &[&str]) -> bool {
    segs.contains(&"content") && segs.last().copied() == Some("thinking")
}

fn is_thinking_config_enum(segs: &[&str]) -> bool {
    segs.first().copied() == Some("thinking")
        && matches!(segs.last().copied(), Some("type" | "display"))
}

fn is_summary_path(segs: &[&str]) -> bool {
    segs.contains(&"summary")
}

fn is_metadata_value(segs: &[&str]) -> bool {
    segs.iter()
        .position(|seg| *seg == "metadata")
        .is_some_and(|index| index + 1 < segs.len())
}

fn is_mcp_identifier(segs: &[&str]) -> bool {
    if !segs.contains(&"mcp_servers") {
        return false;
    }
    if segs
        .iter()
        .any(|seg| matches!(*seg, "command" | "args" | "env"))
    {
        return false;
    }
    matches!(segs.last().copied(), Some("name" | "type" | "id"))
}

fn is_mcp_free_text(segs: &[&str]) -> bool {
    segs.contains(&"mcp_servers") && !is_mcp_identifier(segs)
}

/// Claude Code fields whose bytes are generated, not prose. A stored vault
/// term is ignored only when the whole value has one of these shapes.
#[derive(Clone, Copy)]
enum StructuralFormat {
    UserId,
    EditType,
    ToolCallId,
}

fn structural_format(path: &str) -> Option<StructuralFormat> {
    if path == "metadata.user_id" {
        return Some(StructuralFormat::UserId);
    }
    let segs: Vec<&str> = path.split('.').filter(|seg| !seg.is_empty()).collect();
    if segs.len() == 4
        && segs[0] == "context_management"
        && segs[1] == "edits"
        && segs[2].bytes().all(|byte| byte.is_ascii_digit())
        && segs[3] == "type"
    {
        return Some(StructuralFormat::EditType);
    }
    if segs.len() == 5
        && segs[0] == "messages"
        && !segs[1].is_empty()
        && segs[1].bytes().all(|byte| byte.is_ascii_digit())
        && segs[2] == "content"
        && !segs[3].is_empty()
        && segs[3].bytes().all(|byte| byte.is_ascii_digit())
        && matches!(segs[4], "id" | "tool_use_id")
    {
        return Some(StructuralFormat::ToolCallId);
    }
    None
}

fn structural_format_ok(kind: StructuralFormat, text: &str) -> bool {
    match kind {
        StructuralFormat::UserId => user_id_ok(text),
        StructuralFormat::EditType => edit_type_ok(text),
        StructuralFormat::ToolCallId => tool_call_id_ok(text),
    }
}

/// `user_<hex>_account_<uuid>_session_<uuid>`, or a JSON object string whose
/// keys are only `device_id`, `account_uuid`, and `session_id`. Each value
/// is hex, a UUID, or empty.
fn user_id_ok(text: &str) -> bool {
    legacy_user_id(text) || json_user_id(text)
}

fn legacy_user_id(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("user_") else {
        return false;
    };
    let Some((hex, rest)) = split_marker(rest, "_account_") else {
        return false;
    };
    if !is_hex(hex) {
        return false;
    }
    let Some((account, session)) = split_marker(rest, "_session_") else {
        return false;
    };
    is_uuid(account) && is_uuid(session)
}

fn json_user_id(text: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(map) = value.as_object() else {
        return false;
    };
    if map.is_empty() {
        return false;
    }
    map.iter().all(|(key, value)| {
        matches!(key.as_str(), "device_id" | "account_uuid" | "session_id")
            && value.as_str().is_some_and(hex_uuid_or_empty)
    })
}

fn split_marker<'a>(text: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let index = text.find(marker)?;
    Some((&text[..index], &text[index + marker.len()..]))
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_uuid(text: &str) -> bool {
    let mut parts = text.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    let lengths = [8, 4, 4, 4, 12];
    if first.len() != lengths[0] || !first.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    for length in lengths.into_iter().skip(1) {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != length || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn hex_uuid_or_empty(text: &str) -> bool {
    text.is_empty() || is_hex(text) || is_uuid(text)
}

/// Anthropic server-generated tool-call ids.
///
/// Observed values are `toolu_`, `srvtoolu_`, or `mcptoolu_` plus 24 token
/// characters (`01` and 22 more from `[A-Za-z0-9]`). Bedrock ids insert an
/// extra `bdrk_` marker and stay inside `[A-Za-z0-9_-]`. The suffix floor
/// rejects short placeholders such as `toolu_x`. The whole value stays at
/// most 64 characters, matching the Messages API id charset.
fn tool_call_id_ok(text: &str) -> bool {
    let Some(rest) = ["mcptoolu_", "srvtoolu_", "toolu_"]
        .into_iter()
        .find_map(|prefix| text.strip_prefix(prefix))
    else {
        return false;
    };
    if rest.len() < 16 || text.len() > 64 {
        return false;
    }
    rest.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// `^[a-z][a-z_]*_[0-9]{8}$`
fn edit_type_ok(text: &str) -> bool {
    let Some((head, tail)) = text.rsplit_once('_') else {
        return false;
    };
    if tail.len() != 8 || !tail.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let mut chars = head.chars();
    match chars.next() {
        Some(ch) if ch.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch == '_')
}

fn is_unknown_top_level(segs: &[&str]) -> bool {
    let Some(root) = segs.first().copied() else {
        return false;
    };
    !(request_config_key(root) || known_structural_root(root))
}

fn known_structural_root(root: &str) -> bool {
    matches!(
        root,
        "messages"
            | "system"
            | "instructions"
            | "tools"
            | "input"
            | "max_tokens"
            | "max_output_tokens"
            | "temperature"
            | "top_p"
            | "stream"
            | "metadata"
            | "mcp_servers"
            | "thinking"
    )
}

/// A concealed path is returned to the client. A segment that is itself a
/// builtin secret is replaced so the refusal does not repeat that value.
fn scrub_concealed_path(path: &str) -> String {
    path.split('.')
        .map(|seg| {
            if crate::secrets::builtin_whole_key(seg).is_some() {
                "<key>"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn join_path(parent: &str, piece: &str) -> String {
    if parent.is_empty() {
        piece.to_string()
    } else {
        format!("{parent}.{piece}")
    }
}

/// Opaque blobs a provider issued. The client has to send them back
/// byte-identical, and they are not text a person wrote.
///
/// Base64 uses `+`, `/`, and `=`. Those are word boundaries, so a short
/// keyword can match inside the blob by chance. The exemption is this
/// allowlist, not a check for a base64-looking string. Thinking text, tool
/// names, summaries, metadata, and every other sealed field stay on the
/// refusal check.
fn provider_issued_blob(parent_type: Option<&str>, key: &str) -> bool {
    matches!(
        (parent_type, key),
        // Anthropic thinking block. `signature` is the model's base64 blob.
        (Some("thinking"), "signature")
            // Anthropic redacted-thinking payload. Other `data` fields stay checked.
            | (Some("redacted_thinking"), "data")
            // OpenAI reasoning ciphertext. An include entry such as
            // "reasoning.encrypted_content" is a different field.
            | (Some("reasoning"), "encrypted_content")
    )
}

fn element_node(kind: Node) -> Node {
    match kind {
        Node::Tools => Node::Tool,
        Node::Messages | Node::RequestItems => Node::RequestItem,
        Node::ContentBlocks => Node::Content,
        Node::ToolCalls => Node::ToolCall,
        Node::SchemaEnum => Node::Opaque,
        Node::Schema => Node::Schema,
        Node::ToolInput | Node::Text | Node::Fragment => Node::Text,
        _ => Node::Opaque,
    }
}

fn refine(kind: Node, map: &serde_json::Map<String, Value>) -> Node {
    let Some(ty) = map.get("type").and_then(Value::as_str) else {
        return kind;
    };
    match kind {
        Node::RequestItem | Node::Message | Node::Content => match ty {
            "function_call" => Node::FunctionCall,
            "function_call_output" => Node::FunctionCallOutput,
            "tool_use" => Node::ToolUse,
            "tool_result" => Node::ToolResult,
            "message" => Node::Message,
            "document" => Node::Document,
            "text" | "input_text" | "output_text" => Node::TextBlock,
            "thinking" | "redacted_thinking" => Node::Opaque,
            _ => kind,
        },
        _ => kind,
    }
}

/// Top-level fields the upstream parses as protocol or config, not prose.
fn request_config_key(key: &str) -> bool {
    matches!(
        key,
        "model"
            | "service_tier"
            | "tool_choice"
            | "user"
            | "reasoning_effort"
            | "verbosity"
            | "truncation"
            | "prompt_cache_key"
            | "safety_identifier"
            | "previous_response_id"
            | "prompt_cache_retention"
            | "conversation"
    )
}

fn is_api_body(map: &serde_json::Map<String, Value>) -> bool {
    const KEYS: &[&str] = &[
        "messages",
        "system",
        "tools",
        "input",
        "tool_choice",
        "thinking",
        "output_config",
        "max_tokens",
        "max_output_tokens",
        "context_management",
        "mcp_servers",
    ];
    KEYS.iter().any(|key| map.contains_key(*key))
}

fn text_or_blocks(value: &Value) -> Node {
    if value.is_array() {
        Node::ContentBlocks
    } else if value.is_string() {
        Node::Text
    } else if value.is_object() {
        Node::ToolInput
    } else {
        Node::Opaque
    }
}

fn child_node(parent: Node, key: &str, value: &Value) -> Node {
    if key == "cache_control" {
        return Node::Frozen;
    }
    match parent {
        Node::Fragment => Node::Text,
        Node::Request => match key {
            "system" | "instructions" => text_or_blocks(value),
            "messages" => Node::Messages,
            "input" => {
                if value.is_string() {
                    Node::Text
                } else if value.is_array() {
                    Node::RequestItems
                } else {
                    Node::Opaque
                }
            }
            "tools" => Node::Tools,
            // Named protocol and config fields stay. Any other string or
            // number is still scanned, so a secret parked beside the body
            // (the leak harness echo field, a personnummer stored as a
            // number) does not go upstream. Objects and arrays that are not
            // in the allowlist stay whole: thinking, metadata, output_config.
            _ if request_config_key(key) => Node::Opaque,
            _ if value.is_string() || value.is_number() => Node::Text,
            _ => Node::Opaque,
        },
        Node::Message | Node::RequestItem => match key {
            "tool_calls" => Node::ToolCalls,
            "content" => text_or_blocks(value),
            _ => Node::Opaque,
        },
        Node::Content => match key {
            "text" => Node::Text,
            "content" => text_or_blocks(value),
            "source" => Node::DocumentSource,
            _ => Node::Opaque,
        },
        Node::TextBlock => match key {
            "text" => Node::Text,
            _ => Node::Opaque,
        },
        Node::Document => match key {
            "source" => Node::DocumentSource,
            _ => Node::Opaque,
        },
        Node::DocumentSource => match key {
            "data" | "text" | "url" => {
                if value.is_string() {
                    Node::Text
                } else {
                    Node::Opaque
                }
            }
            "content" => text_or_blocks(value),
            _ => Node::Opaque,
        },
        Node::Tool => match key {
            "description" => Node::Text,
            "input_schema" | "parameters" => Node::Schema,
            "function" => Node::FunctionSpec,
            "custom" => {
                if value.is_object() {
                    Node::Tool
                } else {
                    Node::Text
                }
            }
            _ => Node::Opaque,
        },
        Node::FunctionSpec => match key {
            "description" | "arguments" => Node::Text,
            "parameters" => Node::Schema,
            _ => Node::Opaque,
        },
        Node::ToolUse => match key {
            "input" => {
                if value.is_string() {
                    Node::Text
                } else {
                    Node::ToolInput
                }
            }
            _ => Node::Opaque,
        },
        Node::ToolResult => match key {
            "content" => text_or_blocks(value),
            _ => Node::Opaque,
        },
        Node::ToolCall => match key {
            "function" => Node::FunctionSpec,
            _ => Node::Opaque,
        },
        Node::FunctionCall => match key {
            "arguments" => Node::Text,
            _ => Node::Opaque,
        },
        Node::FunctionCallOutput => match key {
            "output" => text_or_blocks(value),
            _ => Node::Opaque,
        },
        Node::ToolInput => {
            if value.is_string() {
                Node::Text
            } else {
                Node::ToolInput
            }
        }
        Node::Schema => schema_child(key, value),
        Node::SchemaProps => Node::Schema,
        Node::Text => Node::Text,
        Node::Opaque | Node::Frozen | Node::SchemaEnum => Node::Opaque,
        Node::Tools
        | Node::Messages
        | Node::RequestItems
        | Node::ContentBlocks
        | Node::ToolCalls => Node::Opaque,
    }
}

fn schema_child(key: &str, value: &Value) -> Node {
    match key {
        "type" | "format" | "$ref" | "$id" | "$schema" | "pattern" | "contentMediaType"
        | "contentEncoding" | "const" => Node::Opaque,
        "description" | "title" | "$comment" => Node::Text,
        "enum" | "required" => Node::SchemaEnum,
        "properties" | "patternProperties" | "$defs" | "definitions" => Node::SchemaProps,
        "items"
        | "additionalProperties"
        | "unevaluatedProperties"
        | "unevaluatedItems"
        | "not"
        | "if"
        | "then"
        | "else"
        | "contains"
        | "propertyNames"
        | "prefixItems" => Node::Schema,
        "oneOf" | "anyOf" | "allOf" => Node::Schema,
        _ => {
            if value.is_string() {
                Node::Opaque
            } else {
                Node::Schema
            }
        }
    }
}

enum JsonPass {
    Done {
        out: Vec<u8>,
        hits: Vec<Hit>,
        pre_dropped: usize,
    },
    Refused {
        paths: Vec<Concealed>,
        snapshot: Value,
        pre_dropped: usize,
    },
}

struct ThinkingLoc {
    message: usize,
    block: usize,
}

struct Concealed {
    path: String,
    /// Fixed label from code: `keyword`, `learned`, `secret`, `secret:<builtin>`,
    /// or `vault:<category>`. Never the matched text.
    kind: String,
}

fn refuse_concealed(
    items: &[Concealed],
    value: &Value,
    drop_on: bool,
) -> Result<(Vec<u8>, Vec<Hit>)> {
    let mut hint = false;
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let reason = refusal_reason(&item.path, value, drop_on);
        if reason == "drop off" {
            hint = true;
        }
        parts.push(format!("{}: {reason}; {}", item.path, item.kind));
    }
    let listed = parts.join(", ");
    let mut line = format!(
        "refused: {} non-text field(s) contain a configured term ({listed})",
        items.len()
    );
    if hint {
        line.push_str(
            ". Set [redact] drop_poisoned_thinking = true in .symveil.toml to remove older assistant thinking",
        );
    }
    tracing::warn!(refusal = %line, "configured term refused");
    bail!(line);
}

/// Builtin detector ids only. A user rule name would identify the term, so
/// those stay the generic `secret` label.
fn secret_kind(rule: &str) -> String {
    let builtin = crate::secrets::builtin_rule_names()
        .into_iter()
        .chain(crate::scan::NETWORK_RULES.iter().copied())
        .any(|name| name == rule);
    if builtin {
        format!("secret:{rule}")
    } else {
        "secret".to_string()
    }
}

fn refusal_reason(path: &str, value: &Value, drop_on: bool) -> &'static str {
    match thinking_drop_class(path, value) {
        ThinkingDrop::Protected => "latest assistant turn (not droppable)",
        ThinkingDrop::Droppable(_) if !drop_on => "drop off",
        ThinkingDrop::Droppable(_) | ThinkingDrop::NotThinking => "not a thinking field",
    }
}

/// `messages.N.content.M.thinking` on an assistant turn that is not the last
/// message. The latest assistant turn stays protected.
enum ThinkingDrop {
    Droppable(ThinkingLoc),
    Protected,
    NotThinking,
}

fn thinking_drop_class(path: &str, value: &Value) -> ThinkingDrop {
    let Some(loc) = thinking_field_loc(path) else {
        return ThinkingDrop::NotThinking;
    };
    let Some(messages) = value.get("messages").and_then(Value::as_array) else {
        return ThinkingDrop::NotThinking;
    };
    let Some(item) = messages.get(loc.message) else {
        return ThinkingDrop::NotThinking;
    };
    if item.get("role").and_then(Value::as_str) != Some("assistant") {
        return ThinkingDrop::NotThinking;
    }
    let last_assistant = messages
        .iter()
        .rposition(|message| message.get("role").and_then(Value::as_str) == Some("assistant"));
    let protected = last_assistant.filter(|index| *index + 1 == messages.len());
    if protected == Some(loc.message) {
        ThinkingDrop::Protected
    } else {
        ThinkingDrop::Droppable(loc)
    }
}

fn thinking_field_loc(path: &str) -> Option<ThinkingLoc> {
    let mut segs = path.split('.');
    if segs.next() != Some("messages") {
        return None;
    }
    let message = segs.next()?.parse::<usize>().ok()?;
    if segs.next() != Some("content") {
        return None;
    }
    let block = segs.next()?.parse::<usize>().ok()?;
    if segs.next() != Some("thinking") || segs.next().is_some() {
        return None;
    }
    Some(ThinkingLoc { message, block })
}

fn droppable_thinking_loc(path: &str, value: &Value) -> Option<ThinkingLoc> {
    match thinking_drop_class(path, value) {
        ThinkingDrop::Droppable(loc) => Some(loc),
        ThinkingDrop::Protected | ThinkingDrop::NotThinking => None,
    }
}

fn prune_thinking_locs(value: &mut Value, locs: &[ThinkingLoc]) -> usize {
    let mut by_message: HashMap<usize, Vec<usize>> = HashMap::new();
    for loc in locs {
        by_message.entry(loc.message).or_default().push(loc.block);
    }
    let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut removed = 0;
    for (index, blocks) in by_message {
        let Some(message) = messages.get_mut(index) else {
            continue;
        };
        removed += remove_thinking_indices(message, &blocks);
    }
    removed
}

fn remove_thinking_indices(message: &mut Value, indices: &[usize]) -> usize {
    let Some(blocks) = message.get_mut("content").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut remove = indices.to_vec();
    remove.sort_unstable();
    remove.dedup();
    let mut removed = 0;
    for index in remove.into_iter().rev() {
        let thinking = blocks
            .get(index)
            .and_then(Value::as_object)
            .and_then(|block| block.get("type"))
            .and_then(Value::as_str)
            == Some("thinking");
        if thinking {
            blocks.remove(index);
            removed += 1;
        }
    }
    if blocks.is_empty() && removed > 0 {
        blocks.push(serde_json::json!({"type": "text", "text": ""}));
    }
    removed
}

pub struct Engine {
    vault: Vault,
    maskers: Vec<Box<dyn Masker>>,
    allow: HashSet<String>,
    deny: HashSet<String>,
    mode: Mode,
    rule_actions: HashMap<String, Action>,
    category_actions: HashMap<Category, Action>,
    binary_mode: BinaryMode,
    binary_notes: Vec<BinaryNote>,
    /// Field paths where a keyword or vault term sits in a value that is not
    /// redacted. The request is refused instead of forwarded.
    concealed_paths: Vec<Concealed>,
    /// When set, older assistant `thinking` blocks that contain a configured
    /// term are removed instead of refusing the request. The latest assistant
    /// turn is left alone: the API allows that omission only on earlier turns.
    drop_poisoned_thinking: bool,
    dropped_thinking: usize,
}

impl Engine {
    /// Secret and network maskers, plus personal-data rules when `[redact.pii]`
    /// enables any of them. Identifier plugins are added with
    /// [`Engine::with_maskers`].
    pub fn new(vault: Vault, redact: &RedactSection) -> Result<Self> {
        Self::with_maskers(vault, redact, Vec::new())
    }

    /// `extra` plugins run after the built-in maskers. Built-ins are always
    /// installed, including when `extra` is empty. The email rule is one of
    /// those built-ins. Phone and personnummer stay behind `[redact.pii]`.
    pub fn with_maskers(
        vault: Vault,
        redact: &RedactSection,
        extra: Vec<Box<dyn Masker>>,
    ) -> Result<Self> {
        redact.validate()?;
        let allow: HashSet<String> = redact.allow.iter().cloned().collect();
        let deny: HashSet<String> = redact.deny.iter().cloned().collect();
        let (rule_actions, category_actions) = policy_maps(redact)?;
        let mut maskers: Vec<Box<dyn Masker>> = Vec::with_capacity(3 + extra.len());
        maskers.push(Box::new(SecretMasker::compile(
            &redact.secrets,
            &vault,
            redact.high_entropy,
            redact.dotenv,
        )?));
        maskers.push(Box::new(NetworkMasker::compile(&redact.internal_domains)?));
        if let Some(paths) = PathMasker::from_config(redact)? {
            maskers.push(Box::new(paths));
        }
        // Email is part of the built-in set. Phone and personnummer stay
        // opt-in. A config flag cannot turn the email rule off.
        let mut pii = redact.pii.clone();
        pii.email = true;
        maskers.push(Box::new(PiiMasker::compile(&pii)));
        if redact.names.enabled() {
            maskers.push(Box::new(NameMasker::compile(&redact.names)?));
        }
        if !redact.keyword_terms.is_empty() {
            // Always the concealing collector. A different case, a short
            // inflection, or the term at a `_` or camelCase edge is enough
            // for the model to write the configured word into signed thinking.
            maskers.push(Box::new(crate::keywords::KeywordMasker::concealing(
                &redact.keyword_terms,
            )));
        }
        maskers.extend(extra);
        Ok(Self {
            vault,
            maskers,
            allow,
            deny,
            mode: redact.mode,
            rule_actions,
            category_actions,
            binary_mode: BinaryMode::Block,
            binary_notes: Vec::new(),
            concealed_paths: Vec::new(),
            drop_poisoned_thinking: redact.drop_poisoned_thinking,
            dropped_thinking: 0,
        })
    }

    /// `[binary] mode`. The constructed engine withholds inline binaries.
    pub fn set_binary_mode(&mut self, mode: BinaryMode) {
        self.binary_mode = mode;
    }

    /// Blocks replaced by the last [`Engine::redact_bytes`] call.
    pub fn take_binary_notes(&mut self) -> Vec<BinaryNote> {
        std::mem::take(&mut self.binary_notes)
    }

    pub fn placeholder(&self, original: &str) -> Option<&str> {
        self.vault.placeholder(original)
    }

    /// Entries stored in the vault. The count does not include the values.
    pub fn vault_entries(&self) -> usize {
        self.vault.len()
    }

    pub fn save_if_dirty(&mut self) -> Result<()> {
        if self.vault.is_dirty() {
            self.vault.save()?;
        }
        Ok(())
    }

    pub fn restore_map(&self) -> std::collections::HashMap<String, String> {
        self.vault.restore_map()
    }

    pub fn redact_str(&mut self, text: &str) -> Result<(String, Vec<Hit>)> {
        let selected = self.plan(text);
        if selected.iter().any(|span| span.action == Action::Block) {
            let hits = selected
                .iter()
                .filter(|span| span.action == Action::Block)
                .map(|span| hit_from_span(text, span))
                .collect();
            return Ok((text.to_string(), hits));
        }
        self.apply(text, &selected)
    }

    /// Thinking blocks removed by the last [`Engine::redact_bytes`] call.
    pub fn dropped_thinking(&self) -> usize {
        self.dropped_thinking
    }

    pub fn redact_bytes(&mut self, body: &[u8]) -> Result<(Vec<u8>, Vec<Hit>)> {
        self.binary_notes.clear();
        self.concealed_paths.clear();
        self.dropped_thinking = 0;
        if body.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if serde_json::from_slice::<Value>(body).is_ok() {
            // The pre-walk drop cannot see a term this same request stores
            // while redacting an earlier field. A later thinking block is then
            // refused. When every refusal is an older assistant thinking path,
            // those blocks are removed from the unredacted body and the walk
            // runs again from the vault as it was before the failed pass.
            let mut working = body.to_vec();
            for _ in 0..32 {
                let checkpoint = self.vault.checkpoint();
                match self.redact_json_pass(&working)? {
                    JsonPass::Done {
                        out,
                        hits,
                        pre_dropped,
                    } => {
                        self.dropped_thinking += pre_dropped;
                        return Ok((out, hits));
                    }
                    JsonPass::Refused {
                        paths,
                        mut snapshot,
                        pre_dropped,
                    } => {
                        let droppable = self.drop_poisoned_thinking
                            && paths.iter().all(|item| {
                                droppable_thinking_loc(&item.path, &snapshot).is_some()
                            });
                        if !droppable {
                            self.dropped_thinking += pre_dropped;
                            return refuse_concealed(
                                &paths,
                                &snapshot,
                                self.drop_poisoned_thinking,
                            );
                        }
                        let locs: Vec<ThinkingLoc> = paths
                            .iter()
                            .filter_map(|item| droppable_thinking_loc(&item.path, &snapshot))
                            .collect();
                        let removed = prune_thinking_locs(&mut snapshot, &locs);
                        if removed == 0 {
                            self.dropped_thinking += pre_dropped;
                            return refuse_concealed(
                                &paths,
                                &snapshot,
                                self.drop_poisoned_thinking,
                            );
                        }
                        self.vault.restore(checkpoint);
                        self.binary_notes.clear();
                        self.concealed_paths.clear();
                        self.dropped_thinking += pre_dropped + removed;
                        tracing::warn!(
                            dropped = removed,
                            "removed thinking blocks from older assistant turns that contained a configured term"
                        );
                        working = serde_json::to_vec(&snapshot)?;
                    }
                }
            }
            bail!("refused: thinking drop did not settle");
        }
        let text = String::from_utf8_lossy(body);
        let (redacted, hits) = self.redact_str(&text)?;
        if hits.iter().any(|hit| hit.action == Action::Block) {
            return Ok((body.to_vec(), hits));
        }
        Ok((redacted.into_bytes(), hits))
    }

    /// One walk of a JSON body. `snapshot` is the body after the pre-walk drop
    /// and before any placeholder is written, so a later prune uses the same
    /// indexes as the refusal paths.
    fn redact_json_pass(&mut self, body: &[u8]) -> Result<JsonPass> {
        self.binary_notes.clear();
        self.concealed_paths.clear();
        let mut value: Value = serde_json::from_slice(body)?;
        let pre_dropped = self.drop_older_poisoned_thinking(&mut value);
        if pre_dropped > 0 {
            tracing::warn!(
                dropped = pre_dropped,
                "removed thinking blocks from older assistant turns that contained a configured term"
            );
        }
        let snapshot = value.clone();
        // A document with no block action cannot produce a block hit, so
        // the extra plan() of every string only duplicates the walk below.
        if self.any_block_action() {
            let mut blocks = Vec::new();
            self.collect_blocks(&value, &mut blocks);
            if !blocks.is_empty() {
                return Ok(JsonPass::Done {
                    out: body.to_vec(),
                    hits: blocks,
                    pre_dropped,
                });
            }
        }
        let mut hits = Vec::new();
        let root = match &value {
            Value::Object(map) if is_api_body(map) => Node::Request,
            _ => Node::Fragment,
        };
        self.redact_value(&mut value, &mut hits, root, "")?;
        if !self.concealed_paths.is_empty() {
            return Ok(JsonPass::Refused {
                paths: std::mem::take(&mut self.concealed_paths),
                snapshot,
                pre_dropped,
            });
        }
        let out = serde_json::to_vec(&value)?;
        Ok(JsonPass::Done {
            out,
            hits,
            pre_dropped,
        })
    }

    pub fn restore_str(&self, text: &str) -> String {
        let (bytes, _) = stream::restore_all(text.as_bytes(), &self.vault.restore_map(), false);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn restore_bytes(&self, body: &[u8], json_escape: bool) -> (Vec<u8>, usize) {
        stream::restore_all(body, &self.vault.restore_map(), json_escape)
    }

    /// How a JSON node is treated.
    ///
    /// Tool names, ids, roles, schema keywords, and `cache_control` /
    /// `metadata` are identifiers the upstream parses. A placeholder such as
    /// `@@sv:0123abcd@@` is rejected (`tools.0.custom.name` must match
    /// `^[A-Za-z0-9_-]{1,128}$`). Free text — message text, tool descriptions,
    /// and tool-call inputs — is still redacted.
    fn redact_value(
        &mut self,
        value: &mut Value,
        hits: &mut Vec<Hit>,
        kind: Node,
        path: &str,
    ) -> Result<()> {
        if value.is_object() {
            let decision = self.decide_binary(value.as_object().expect("object"));
            match decision {
                binary::Decision::Recurse => {}
                binary::Decision::Leave => return Ok(()),
                binary::Decision::Replace {
                    kind,
                    bytes,
                    text_type,
                } => {
                    self.binary_notes.push(BinaryNote { kind, bytes });
                    *value = binary::withheld_block(text_type, kind, bytes);
                    return Ok(());
                }
            }
        }
        if matches!(kind, Node::Frozen | Node::Opaque) {
            self.collect_sealed(value, path);
            return Ok(());
        }
        let number_text = match &*value {
            Value::Number(number) if !keeps_string(kind) => Some(number.to_string()),
            _ => None,
        };
        if let Some(text) = number_text {
            let (redacted, found) = self.redact_str(&text)?;
            if redacted != text {
                hits.extend(found);
                *value = Value::String(redacted);
            }
            return Ok(());
        }
        match value {
            Value::String(text) => {
                if keeps_string(kind) {
                    self.note_sealed_string(text, path);
                    return Ok(());
                }
                let (redacted, found) = self.redact_str(text)?;
                *text = redacted;
                hits.extend(found);
            }
            Value::Array(items) => {
                let child = element_node(kind);
                for (index, item) in items.iter_mut().enumerate() {
                    let child_path = join_path(path, &index.to_string());
                    self.redact_value(item, hits, child, &child_path)?;
                }
                if !matches!(kind, Node::SchemaEnum | Node::Opaque | Node::Frozen) {
                    self.seal_array(items, hits)?;
                }
            }
            Value::Object(map) => {
                self.redact_object(map, hits, kind, path)?;
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
        Ok(())
    }

    /// Older assistant thinking that the refusal check would reject.
    /// The latest assistant message is kept when it is the last message:
    /// dropping that turn's thinking is not allowed. The plaintext is removed
    /// here and is not forwarded.
    fn drop_older_poisoned_thinking(&mut self, value: &mut Value) -> usize {
        if !self.drop_poisoned_thinking {
            return 0;
        }
        let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) else {
            return 0;
        };
        let last_assistant = messages
            .iter()
            .rposition(|message| message.get("role").and_then(Value::as_str) == Some("assistant"));
        let protected = last_assistant.filter(|index| *index + 1 == messages.len());
        let mut dropped = 0;
        for (index, message) in messages.iter_mut().enumerate() {
            if protected == Some(index) {
                continue;
            }
            if message.get("role").and_then(Value::as_str) != Some("assistant") {
                continue;
            }
            dropped += self.drop_thinking_blocks(message);
        }
        dropped
    }

    fn drop_thinking_blocks(&mut self, message: &mut Value) -> usize {
        let Some(blocks) = message.get_mut("content").and_then(Value::as_array_mut) else {
            return 0;
        };
        let before = blocks.len();
        let mut keep = Vec::with_capacity(blocks.len());
        for block in blocks.drain(..) {
            if self.poisoned_thinking_block(&block) {
                continue;
            }
            keep.push(block);
        }
        let removed = before - keep.len();
        if keep.is_empty() && removed > 0 {
            keep.push(serde_json::json!({"type": "text", "text": ""}));
        }
        *blocks = keep;
        removed
    }

    fn poisoned_thinking_block(&mut self, block: &Value) -> bool {
        let Some(map) = block.as_object() else {
            return false;
        };
        if map.get("type").and_then(Value::as_str) != Some("thinking") {
            return false;
        }
        let Some(text) = map.get("thinking").and_then(Value::as_str) else {
            return false;
        };
        // Same predicate as the refusal walk for this field. A learned symbol
        // or a secret span refuses thinking, so it has to be dropped here too.
        // `seal_policy` is what picks that predicate, so the two cannot drift.
        self.would_refuse_sealed(text, seal_policy("messages.0.content.0.thinking"))
    }

    /// The check [`note_sealed`] uses. Thinking drop calls this with the
    /// policy for a thinking path, so a block is removed exactly when that
    /// field would be refused.
    fn would_refuse_sealed(&mut self, text: &str, policy: SealPolicy) -> bool {
        match policy {
            SealPolicy::Identifier => self.sealed_identifier(text),
            SealPolicy::Strict => self.sealed_strict(text),
        }
    }

    /// Identifier slot: a keyword, a non-codename vault term, or a builtin
    /// secret that is the entire value. Learned symbols stay. The field is
    /// not rewritten; a hit refuses the request.
    pub fn contains_configured_term(&mut self, text: &str) -> bool {
        self.sealed_identifier(text)
    }

    fn sealed_identifier(&mut self, text: &str) -> bool {
        self.identifier_refusal_kind(text).is_some()
    }

    fn sealed_strict(&mut self, text: &str) -> bool {
        self.strict_refusal_kind(text).is_some()
    }

    /// Kind label for a strict refusal. Names come from code, not from the text.
    fn strict_refusal_kind(&mut self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        if let Some(hit) = crate::secrets::builtin_whole_key(text) {
            return Some(secret_kind(&hit.rule));
        }
        for span in self.plan(text) {
            if let Some(kind) = self.span_strict_kind(text, &span) {
                return Some(kind);
            }
        }
        None
    }

    fn span_strict_kind(&self, text: &str, span: &Span) -> Option<String> {
        let matched = &text[span.start..span.end];
        if span.rule.as_deref() == Some("keyword") {
            return Some("keyword".to_string());
        }
        if learned_symbol_rule(span.rule.as_deref())
            || learned_symbol_rule(self.vault.rule_of(matched))
        {
            return Some("learned".to_string());
        }
        if span.category == Category::Secret {
            return Some(secret_kind(span.rule.as_deref().unwrap_or("")));
        }
        match self.vault.category_of(matched) {
            Some(Category::Codename) | None => None,
            Some(category) => Some(format!("vault:{}", category.as_str())),
        }
    }

    fn identifier_refusal_kind(&mut self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        if let Some(hit) = crate::secrets::builtin_whole_key(text) {
            return Some(secret_kind(&hit.rule));
        }
        // Learned symbols that equal protocol tokens stay in identifier slots.
        // A keyword or any other vault term is refused.
        for span in self.plan(text) {
            if span.rule.as_deref() == Some("keyword") {
                return Some("keyword".to_string());
            }
            let matched = &text[span.start..span.end];
            if learned_symbol_rule(span.rule.as_deref())
                || learned_symbol_rule(self.vault.rule_of(matched))
            {
                continue;
            }
            match self.vault.category_of(matched) {
                Some(Category::Codename) | None => {}
                Some(category) => return Some(format!("vault:{}", category.as_str())),
            }
        }
        None
    }

    pub(crate) fn configured_term_kind(&mut self, text: &str) -> Option<String> {
        self.identifier_refusal_kind(text)
    }

    pub(crate) fn immutable_secret_kind(&mut self, text: &str) -> Option<String> {
        self.strict_refusal_kind(text)
    }

    fn note_sealed_string(&mut self, text: &str, path: &str) {
        self.note_sealed(text, path, SealPolicy::Identifier);
    }

    fn note_sealed(&mut self, text: &str, path: &str, policy: SealPolicy) {
        let kind = if let Some(format) = structural_format(path) {
            self.structural_refusal_kind(text, format)
        } else {
            match policy {
                SealPolicy::Identifier => self.identifier_refusal_kind(text),
                SealPolicy::Strict => self.strict_refusal_kind(text),
            }
        };
        if let Some(kind) = kind {
            self.push_concealed(if path.is_empty() { "request" } else { path }, kind);
        }
    }

    /// `metadata.user_id`, `context_management.edits.N.type`, and Anthropic
    /// tool-call ids on `messages.N.content.M.id` and
    /// `messages.N.content.M.tool_use_id`.
    ///
    /// A stored vault term inside a well-formed value does not refuse the
    /// request. The same term in any other shape still refuses. A keyword,
    /// a learned symbol, a builtin secret that is the whole value, or a
    /// secret-detector hit that is not itself a stored vault term still
    /// refuses, including when the format matches.
    fn structural_refusal_kind(&mut self, text: &str, format: StructuralFormat) -> Option<String> {
        let formatted = structural_format_ok(format, text);
        if let Some(hit) = crate::secrets::builtin_whole_key(text) {
            return Some(secret_kind(&hit.rule));
        }
        let mut vault_kind = None;
        for span in self.plan(text) {
            let matched = &text[span.start..span.end];
            if span.rule.as_deref() == Some("keyword") {
                return Some("keyword".to_string());
            }
            if learned_symbol_rule(span.rule.as_deref())
                || learned_symbol_rule(self.vault.rule_of(matched))
            {
                return Some("learned".to_string());
            }
            match self.vault.category_of(matched) {
                Some(Category::Codename) | None => {
                    if span.category == Category::Secret {
                        return Some(secret_kind(span.rule.as_deref().unwrap_or("")));
                    }
                }
                Some(category) => {
                    vault_kind = Some(format!("vault:{}", category.as_str()));
                }
            }
        }
        if formatted {
            None
        } else {
            vault_kind
        }
    }

    fn push_concealed(&mut self, path: &str, kind: String) {
        let path = scrub_concealed_path(path);
        if self.concealed_paths.iter().any(|item| item.path == path) {
            return;
        }
        self.concealed_paths.push(Concealed { path, kind });
    }

    fn collect_sealed(&mut self, value: &Value, path: &str) {
        let policy = seal_policy(path);
        match value {
            Value::String(text) => self.note_sealed(text, path, policy),
            Value::Number(number) => self.note_sealed(&number.to_string(), path, policy),
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let child = join_path(path, &index.to_string());
                    self.collect_sealed(item, &child);
                }
            }
            Value::Object(map) => self.collect_sealed_map(map, path),
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn collect_sealed_map(&mut self, map: &serde_json::Map<String, Value>, path: &str) {
        let parent_type = map.get("type").and_then(Value::as_str);
        for (key, child) in map {
            if provider_issued_blob(parent_type, key) {
                continue;
            }
            let child_path = join_path(path, key);
            self.collect_sealed(child, &child_path);
        }
    }

    fn decide_binary(&self, object: &serde_json::Map<String, Value>) -> binary::Decision {
        binary::decide(object, self.binary_mode, |bytes| self.bytes_have_hit(bytes))
    }

    /// ASCII (each byte as a character), UTF-8, and UTF-16LE. A hit is a
    /// detector span or a learned vault term. The bytes themselves are not logged.
    fn bytes_have_hit(&self, bytes: &[u8]) -> bool {
        let latin1: String = bytes.iter().copied().map(char::from).collect();
        if self.text_has_hit(&latin1) {
            return true;
        }
        if bytes.iter().any(|byte| *byte >= 128) {
            let utf8 = String::from_utf8_lossy(bytes);
            if self.text_has_hit(&utf8) {
                return true;
            }
        }
        if bytes.len() < 2 {
            return false;
        }
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        self.text_has_hit(&String::from_utf16_lossy(&units))
    }

    fn text_has_hit(&self, text: &str) -> bool {
        if !self.plan(text).is_empty() {
            return true;
        }
        const MIN_CHARS: usize = 3;
        self.vault.iter().any(|entry| {
            let original = entry.original.as_str();
            original.chars().count() >= MIN_CHARS && text.contains(original)
        })
    }

    /// Scan a JSON object key.
    ///
    /// Learned name terms and vault literals never rename a key. A key is
    /// masked only when a builtin secret rule matches the whole key, such as
    /// an AWS access key id used as the field name. A secret inside a longer
    /// key stays, because replacing a prefix would drop the field. String
    /// values are still scanned in full.
    fn redact_key(&mut self, key: &str) -> Result<(String, Vec<Hit>)> {
        let Some(found) = crate::secrets::builtin_whole_key(key) else {
            return Ok((key.to_string(), Vec::new()));
        };
        let action = self.resolve(Category::Secret, Some(found.rule.as_str()));
        let span = Span {
            start: 0,
            end: key.len(),
            priority: PRI_SECRET,
            category: Category::Secret,
            rule: Some(found.rule),
            action,
        };
        if action == Action::Block {
            return Ok((key.to_string(), vec![hit_from_span(key, &span)]));
        }
        self.apply(key, &[span])
    }

    /// Object keys are scanned, and a string value is also tried in its key's
    /// assignment context so `"password": "…"` matches the same rule as text.
    ///
    /// A learned term or a vault literal must not rename the key. xAI treats
    /// an input item with no `type` as a message and then requires `role` and
    /// `content`. Renaming any of those fields, or any other field, makes the
    /// body fail to deserialize. A builtin secret that is the entire key is
    /// still masked.
    fn redact_object(
        &mut self,
        map: &mut serde_json::Map<String, Value>,
        hits: &mut Vec<Hit>,
        kind: Node,
        path: &str,
    ) -> Result<()> {
        let kind = refine(kind, map);
        if matches!(kind, Node::Frozen | Node::Opaque) {
            self.collect_sealed_map(map, path);
            return Ok(());
        }
        // Read before the loop removes keys. The blob allowlist is keyed by
        // the parent object's type, not by the string's shape.
        let parent_type = map.get("type").and_then(Value::as_str).map(str::to_owned);
        let keep_keys = matches!(kind, Node::SchemaProps);
        let seal = matches!(kind, Node::Text | Node::ToolInput);
        let keys: Vec<String> = map.keys().cloned().collect();
        let mut rebuilt = Vec::with_capacity(keys.len());
        for key in keys {
            let mut child = map.remove(&key).expect("key present");
            let child_kind = child_node(kind, &key, &child);
            let child_path = join_path(path, &key);
            let (redacted_key, key_hits) = if keep_keys {
                if let Some(kind) = self.identifier_refusal_kind(&key) {
                    self.push_concealed(&join_path(path, &key), kind);
                }
                (key.clone(), Vec::new())
            } else {
                self.redact_key(&key)?
            };
            hits.extend(key_hits);
            if provider_issued_blob(parent_type.as_deref(), &key) {
                // Provider ciphertext stays byte-identical and is not a term hit.
                rebuilt.push((redacted_key, child));
                continue;
            }
            if matches!(child_kind, Node::Frozen) {
                self.collect_sealed(&child, &child_path);
                rebuilt.push((redacted_key, child));
                continue;
            }
            if let Value::String(text) = &child {
                if keeps_string(child_kind) {
                    // Protocol tokens and schema identifiers stay byte for byte.
                    self.note_sealed_string(text, &child_path);
                } else if let Some(hit) = self.labeled_value_hit(&key, text)? {
                    let placeholder = hit.placeholder.clone();
                    hits.push(hit);
                    child = Value::String(placeholder);
                } else {
                    self.redact_value(&mut child, hits, child_kind, &child_path)?;
                }
            } else {
                self.redact_value(&mut child, hits, child_kind, &child_path)?;
            }
            rebuilt.push((redacted_key, child));
        }
        if seal {
            self.seal_object_values(&mut rebuilt, hits)?;
        }
        map.clear();
        for (key, child) in rebuilt {
            map.insert(key, child);
        }
        Ok(())
    }

    /// Adjacent JSON strings, and adjacent `{type:text, text}` chunks, are
    /// scanned one at a time. A key that is split across that boundary is
    /// still two fragments upstream until both pieces are masked.
    fn seal_array(&mut self, items: &mut [Value], hits: &mut Vec<Hit>) -> Result<()> {
        let mut index = 0;
        while index + 1 < items.len() {
            if let (Value::String(left), Value::String(right)) = (&items[index], &items[index + 1])
            {
                if fragment_may_split(left) || fragment_may_split(right) {
                    let left = left.clone();
                    let right = right.clone();
                    let (new_left, new_right, found) = self.mask_boundary(&left, &right)?;
                    if !found.is_empty() {
                        items[index] = Value::String(new_left);
                        items[index + 1] = Value::String(new_right);
                        hits.extend(found);
                    }
                }
            }
            index += 1;
        }
        index = 0;
        while index + 1 < items.len() {
            let pair = match (chunk_text(&items[index]), chunk_text(&items[index + 1])) {
                (Some(left), Some(right))
                    if fragment_may_split(left) || fragment_may_split(right) =>
                {
                    Some((left.to_string(), right.to_string()))
                }
                _ => None,
            };
            if let Some((left, right)) = pair {
                let (new_left, new_right, found) = self.mask_boundary(&left, &right)?;
                if !found.is_empty() {
                    set_chunk_text(&mut items[index], new_left);
                    set_chunk_text(&mut items[index + 1], new_right);
                    hits.extend(found);
                }
            }
            index += 1;
        }
        self.seal_keyword_splits_array(items, hits)?;
        Ok(())
    }

    fn seal_object_values(
        &mut self,
        rebuilt: &mut [(String, Value)],
        hits: &mut Vec<Hit>,
    ) -> Result<()> {
        let mut index = 0;
        while index + 1 < rebuilt.len() {
            if let (Value::String(left), Value::String(right)) =
                (&rebuilt[index].1, &rebuilt[index + 1].1)
            {
                if fragment_may_split(left) || fragment_may_split(right) {
                    let left = left.clone();
                    let right = right.clone();
                    let (new_left, new_right, found) = self.mask_boundary(&left, &right)?;
                    if !found.is_empty() {
                        rebuilt[index].1 = Value::String(new_left);
                        rebuilt[index + 1].1 = Value::String(new_right);
                        hits.extend(found);
                    }
                }
            }
            index += 1;
        }
        Ok(())
    }

    /// A keyword split across adjacent strings is one word upstream. The AWS
    /// boundary pass does not look for keywords, and a pair pass misses a
    /// word broken into three blocks.
    fn seal_keyword_splits_array(
        &mut self,
        items: &mut [Value],
        hits: &mut Vec<Hit>,
    ) -> Result<()> {
        if !self.has_keywords() {
            return Ok(());
        }
        let mut index = 0;
        while index < items.len() {
            if items[index].is_string() {
                let start = index;
                while index < items.len() && items[index].is_string() {
                    index += 1;
                }
                if index - start >= 2 {
                    let mut parts: Vec<String> = items[start..index]
                        .iter()
                        .map(|item| item.as_str().unwrap_or("").to_string())
                        .collect();
                    self.mask_keyword_run(&mut parts, hits)?;
                    for (slot, part) in items[start..index].iter_mut().zip(parts) {
                        *slot = Value::String(part);
                    }
                }
                continue;
            }
            if chunk_text(&items[index]).is_some() {
                let start = index;
                while index < items.len() && chunk_text(&items[index]).is_some() {
                    index += 1;
                }
                if index - start >= 2 {
                    let mut parts: Vec<String> = items[start..index]
                        .iter()
                        .filter_map(chunk_text)
                        .map(str::to_string)
                        .collect();
                    self.mask_keyword_run(&mut parts, hits)?;
                    for (slot, part) in items[start..index].iter_mut().zip(parts) {
                        set_chunk_text(slot, part);
                    }
                }
                continue;
            }
            index += 1;
        }
        Ok(())
    }

    fn has_keywords(&self) -> bool {
        self.maskers
            .iter()
            .any(|masker| masker.name() == "keywords")
    }

    fn mask_keyword_run(&mut self, parts: &mut [String], hits: &mut Vec<Hit>) -> Result<()> {
        // A newline between blocks keeps `suffix` + `qvark` from gluing into
        // one word, and the matcher still sees a keyword broken across blocks.
        let mut concat = String::new();
        let mut offsets = Vec::with_capacity(parts.len());
        let mut ends = Vec::with_capacity(parts.len());
        let mut markers = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            offsets.push(concat.len());
            concat.push_str(part);
            ends.push(concat.len());
            if index + 1 != parts.len() {
                markers.push(concat.len());
                concat.push('\n');
            }
        }
        let spans = self.plan(&concat);
        let mut edits: Vec<Vec<(usize, usize, String)>> = vec![Vec::new(); parts.len()];
        for span in spans {
            if span.action != Action::Redact || span.rule.as_deref() != Some("keyword") {
                continue;
            }
            let touched = (0..parts.len())
                .filter(|index| span.start < ends[*index] && span.end > offsets[*index])
                .count();
            if touched < 2 {
                continue;
            }
            let original = strip_markers(&concat, span.start, span.end, &markers);
            if original.is_empty() {
                continue;
            }
            let placeholder =
                self.vault
                    .assign(&original, Category::Identifier, Some("keyword".into()))?;
            let mut placed = false;
            for index in 0..parts.len() {
                let part_start = offsets[index];
                let part_end = ends[index];
                if span.end <= part_start || span.start >= part_end {
                    continue;
                }
                let local_start = span.start.max(part_start) - part_start;
                let local_end = span.end.min(part_end) - part_start;
                let replacement = if placed {
                    String::new()
                } else {
                    placed = true;
                    placeholder.clone()
                };
                edits[index].push((local_start, local_end, replacement));
            }
            hits.push(Hit {
                original,
                placeholder,
                category: Category::Identifier,
                rule: Some("keyword".into()),
                action: Action::Redact,
            });
        }
        for (part, mut part_edits) in parts.iter_mut().zip(edits) {
            part_edits.sort_by_key(|edit| std::cmp::Reverse(edit.0));
            for (start, end, replacement) in part_edits {
                if start <= end && part.is_char_boundary(start) && part.is_char_boundary(end) {
                    part.replace_range(start..end, &replacement);
                }
            }
        }
        Ok(())
    }

    fn mask_boundary(&mut self, left: &str, right: &str) -> Result<(String, String, Vec<Hit>)> {
        let parts = boundary_parts(left, right);
        if parts.is_empty() {
            return Ok((left.to_string(), right.to_string(), Vec::new()));
        }
        let mut left_spans = Vec::new();
        let mut right_spans = Vec::new();
        for part in parts {
            if part.left {
                left_spans.push((part.start, part.end, part.rule));
            } else {
                right_spans.push((part.start, part.end, part.rule));
            }
        }
        let (left_out, left_hits) = self.mask_spans(left, left_spans)?;
        let (right_out, right_hits) = self.mask_spans(right, right_spans)?;
        let mut hits = left_hits;
        hits.extend(right_hits);
        Ok((left_out, right_out, hits))
    }

    fn mask_spans(
        &mut self,
        text: &str,
        mut spans: Vec<(usize, usize, &'static str)>,
    ) -> Result<(String, Vec<Hit>)> {
        if spans.is_empty() {
            return Ok((text.to_string(), Vec::new()));
        }
        spans.sort_by_key(|span| span.0);
        let mut block = false;
        let mut redact = false;
        for (_, _, rule) in &spans {
            match self.resolve(Category::Secret, Some(rule)) {
                Action::Block => block = true,
                Action::Redact => redact = true,
                Action::Warn => {}
            }
        }
        if block || !redact {
            let hits = spans
                .into_iter()
                .map(|(start, end, rule)| Hit {
                    original: text[start..end].to_string(),
                    placeholder: String::new(),
                    category: Category::Secret,
                    rule: Some(rule.to_string()),
                    action: self.resolve(Category::Secret, Some(rule)),
                })
                .collect();
            return Ok((text.to_string(), hits));
        }
        let mut out = text.to_string();
        let mut hits = Vec::with_capacity(spans.len());
        for (start, end, rule) in spans.into_iter().rev() {
            let original = out[start..end].to_string();
            let placeholder =
                self.vault
                    .assign(&original, Category::Secret, Some(rule.to_string()))?;
            out.replace_range(start..end, &placeholder);
            hits.push(Hit {
                original,
                placeholder,
                category: Category::Secret,
                rule: Some(rule.to_string()),
                action: Action::Redact,
            });
        }
        hits.reverse();
        Ok((out, hits))
    }

    /// When the isolated value is not itself a token, rebuild `"key": "value"`
    /// and keep a redaction only if that probe masks the value and nothing else.
    ///
    /// The probe exists so assignment rules can see the label. Other keys
    /// cannot change a whole-value hit, so they go straight to a scan of the
    /// value. The bench hashes lock that distinction.
    fn labeled_value_hit(&mut self, key: &str, value: &str) -> Result<Option<Hit>> {
        if key.contains('"') || key.contains('\n') || value.contains('"') || value.contains('\n') {
            return Ok(None);
        }
        if !label_might_cover_the_value(key, value) {
            return Ok(None);
        }
        let probe = format!("\"{key}\": \"{value}\"");
        let (_redacted, hits) = self.redact_str(&probe)?;
        Ok(hits
            .into_iter()
            .find(|hit| hit.action == Action::Redact && hit.original == value))
    }

    fn consider(
        &self,
        text: &str,
        candidate: Candidate,
        blocked: &[(usize, usize)],
        spans: &mut Vec<Span>,
    ) {
        let Candidate {
            start,
            end,
            category,
            rule,
            priority,
            boundary,
        } = candidate;
        if start >= end || end > text.len() {
            return;
        }
        if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            return;
        }
        if overlaps(start, end, blocked) {
            return;
        }
        if !boundary_ok(boundary, text, start, end) {
            return;
        }
        let matched = &text[start..end];
        if self.skipped(matched, category) {
            return;
        }
        let action = self.resolve(category, rule.as_deref());
        spans.push(Span {
            start,
            end,
            priority,
            category,
            rule,
            action,
        });
    }

    fn skipped(&self, matched: &str, category: Category) -> bool {
        // Allow-listing is for identifiers. Secrets and personal data still go.
        if matches!(category, Category::Secret | Category::Pii) {
            return false;
        }
        self.allow.contains(matched) && !self.deny.contains(matched)
    }

    fn plan(&self, text: &str) -> Vec<Span> {
        let blocked = placeholder_ranges(text);
        let mut spans = Vec::new();
        for masker in &self.maskers {
            for candidate in masker.collect(text) {
                self.consider(text, candidate, &blocked, &mut spans);
            }
        }
        // A block match has to win even when a wider warn or redact span
        // covers the same bytes. Otherwise the secret is sent upstream.
        if spans.iter().any(|span| span.action == Action::Block) {
            spans.retain(|span| span.action == Action::Block);
            return spans;
        }
        select_spans(spans)
    }

    /// True when some configured action is block. Observe forces warn, so a
    /// block entry in that mode never fires.
    fn any_block_action(&self) -> bool {
        if self.mode == Mode::Observe {
            return false;
        }
        self.rule_actions
            .values()
            .any(|action| *action == Action::Block)
            || self
                .category_actions
                .values()
                .any(|action| *action == Action::Block)
    }

    fn resolve(&self, category: Category, rule: Option<&str>) -> Action {
        if self.mode == Mode::Observe {
            return Action::Warn;
        }
        if let Some(name) = rule {
            if let Some(action) = self.rule_actions.get(name) {
                return *action;
            }
        }
        self.category_actions
            .get(&category)
            .copied()
            .unwrap_or(Action::Redact)
    }

    fn collect_blocks(&self, value: &Value, hits: &mut Vec<Hit>) {
        match value {
            Value::String(text) => {
                for span in self.plan(text) {
                    if span.action == Action::Block {
                        hits.push(hit_from_span(text, &span));
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.collect_blocks(item, hits);
                }
            }
            Value::Object(map) => {
                for (key, child) in map {
                    for span in self.plan(key) {
                        if span.action == Action::Block {
                            hits.push(hit_from_span(key, &span));
                        }
                    }
                    if let Value::String(text) = child {
                        if !key.contains('"')
                            && !key.contains('\n')
                            && !text.contains('"')
                            && !text.contains('\n')
                        {
                            let probe = format!("\"{key}\": \"{text}\"");
                            for span in self.plan(&probe) {
                                if span.action != Action::Block {
                                    continue;
                                }
                                let hit = hit_from_span(&probe, &span);
                                if hit.original == *text {
                                    hits.push(hit);
                                }
                            }
                        }
                    }
                    self.collect_blocks(child, hits);
                }
            }
            Value::Number(number) => {
                let text = number.to_string();
                for span in self.plan(&text) {
                    if span.action == Action::Block {
                        hits.push(hit_from_span(&text, &span));
                    }
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn apply(&mut self, text: &str, spans: &[Span]) -> Result<(String, Vec<Hit>)> {
        let mut out = String::with_capacity(text.len());
        let mut hits = Vec::with_capacity(spans.len());
        let mut cursor = 0;
        for span in spans {
            out.push_str(&text[cursor..span.start]);
            let original = &text[span.start..span.end];
            let (replacement, placeholder) = match span.action {
                Action::Redact => {
                    let placeholder =
                        self.vault
                            .assign(original, span.category, span.rule.clone())?;
                    (placeholder.clone(), placeholder)
                }
                Action::Warn | Action::Block => (original.to_string(), String::new()),
            };
            hits.push(Hit {
                original: original.to_string(),
                placeholder,
                category: span.category,
                rule: span.rule.clone(),
                action: span.action,
            });
            out.push_str(&replacement);
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        Ok((out, hits))
    }
}

/// Assignment rules are the only detectors that need the key in order to mask
/// the whole value. The check is wider than those patterns: a key that merely
/// contains `pass` or ends in `_KEY` still takes the slow probe. A key outside
/// this set cannot make `"key": "value"` redact `value` when `value` alone
/// would not.
fn fragment_may_split(text: &str) -> bool {
    text.contains("AKIA") || text.contains('/') || text.contains('+')
}

fn strip_markers(text: &str, start: usize, end: usize, markers: &[usize]) -> String {
    let mut out = String::new();
    for (index, ch) in text.char_indices() {
        if index < start {
            continue;
        }
        if index >= end {
            break;
        }
        if markers.contains(&index) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn chunk_text(value: &Value) -> Option<&str> {
    let object = value.as_object()?;
    if let Some(kind) = object.get("type").and_then(Value::as_str) {
        if kind != "text" {
            return None;
        }
    }
    object.get("text")?.as_str()
}

fn set_chunk_text(value: &mut Value, text: String) {
    if let Some(object) = value.as_object_mut() {
        if let Some(slot) = object.get_mut("text") {
            *slot = Value::String(text);
        }
    }
}

fn label_might_cover_the_value(key: &str, value: &str) -> bool {
    if value.len() < 8 {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    if lower.contains("token")
        || lower.contains("secret")
        || lower.contains("pass")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("api-key")
    {
        return true;
    }
    key.to_ascii_uppercase().ends_with("_KEY")
}

fn policy_maps(
    redact: &RedactSection,
) -> Result<(HashMap<String, Action>, HashMap<Category, Action>)> {
    let mut rule_actions = HashMap::new();
    for (name, action) in &redact.builtin_actions {
        rule_actions.insert(name.clone(), *action);
    }
    for secret in &redact.secrets {
        if let Some(action) = secret.action {
            rule_actions.insert(secret.name.clone(), action);
        }
    }
    let mut category_actions = HashMap::new();
    for (name, action) in &redact.category_actions {
        let category = match name.as_str() {
            "secret" => Category::Secret,
            "ip" => Category::Ip,
            "hostname" => Category::Hostname,
            other => anyhow::bail!(
                "unknown category `{other}` in [redact.category]; expected \"secret\", \"ip\", or \"hostname\""
            ),
        };
        category_actions.insert(category, *action);
    }
    Ok((rule_actions, category_actions))
}

fn hit_from_span(text: &str, span: &Span) -> Hit {
    Hit {
        original: text[span.start..span.end].to_string(),
        placeholder: String::new(),
        category: span.category,
        rule: span.rule.clone(),
        action: span.action,
    }
}

pub fn contains_block(hits: &[Hit]) -> bool {
    hits.iter().any(|hit| hit.action == Action::Block)
}

pub fn redact_count(hits: &[Hit]) -> usize {
    hits.iter()
        .filter(|hit| hit.action == Action::Redact)
        .count()
}

/// Rule, category, and length. The matched text is not included.
pub fn match_label(hit: &Hit) -> String {
    let rule = hit.rule.as_deref().unwrap_or(hit.category.as_str());
    format!("{rule} ({}, {} bytes)", hit.category, hit.original.len())
}

pub fn block_message(hits: &[Hit]) -> String {
    let mut parts: Vec<String> = hits
        .iter()
        .filter(|hit| hit.action == Action::Block)
        .map(match_label)
        .collect();
    parts.sort();
    parts.dedup();
    let list = if parts.is_empty() {
        "a configured rule".to_string()
    } else {
        parts.join(", ")
    };
    format!(
        "SymVeil blocked this request before sending it upstream. Matched {list}. Remove the secret or change its action in .symveil.toml."
    )
}

fn boundary_ok(boundary: Boundary, text: &str, start: usize, end: usize) -> bool {
    match boundary {
        Boundary::None => true,
        Boundary::Ident => ident_boundary(text, start, end),
        Boundary::Ip => ip_boundary(text, start, end),
    }
}

fn ident_boundary(text: &str, start: usize, end: usize) -> bool {
    let left_ok = start == 0
        || text[..start]
            .chars()
            .next_back()
            .is_some_and(|ch| !is_ident_continue(ch));
    let right_ok = end == text.len()
        || text[end..]
            .chars()
            .next()
            .is_some_and(|ch| !is_ident_continue(ch));
    left_ok && right_ok
}

fn ip_boundary(text: &str, start: usize, end: usize) -> bool {
    crate::scan::ip_boundary_ok(text, start, end)
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn overlaps(start: usize, end: usize, blocked: &[(usize, usize)]) -> bool {
    blocked
        .iter()
        .any(|&(left, right)| start < right && end > left)
}

fn select_spans(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.end.cmp(&a.end))
            .then(b.priority.cmp(&a.priority))
    });
    let mut selected = Vec::with_capacity(spans.len());
    let mut cursor = 0;
    for span in spans {
        if span.start < cursor {
            continue;
        }
        cursor = span.end;
        selected.push(span);
    }
    selected
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as Base64;

    use crate::config::{
        Action, BinaryMode, Config, Mode, NamesSection, PiiSection, RedactSection, SecretRule,
        UserPattern,
    };

    fn engine(redact: RedactSection) -> Engine {
        Engine::new(Vault::ephemeral(), &redact).unwrap()
    }

    #[test]
    fn vault_identifiers_are_not_masked_by_the_free_engine() {
        let mut vault = Vault::ephemeral();
        vault
            .assign("aurora_rcc_enable_pll", Category::Function, None)
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let input = "call aurora_rcc_enable_pll()";
        let (redacted, hits) = engine.redact_str(input).unwrap();
        assert!(hits.is_empty());
        assert_eq!(redacted, input);
    }

    #[test]
    fn deny_list_and_code_name_patterns_are_not_free_tier_masks() {
        let mut engine = Engine::new(
            Vault::ephemeral(),
            &RedactSection {
                deny: vec!["aurora_rcc_enable_pll".into()],
                patterns: vec![UserPattern {
                    name: "code".into(),
                    regex: r"(?i)\baurora(?:-[a-z0-9]+)?\b".into(),
                    category: Some("codename".into()),
                }],
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let input = "call aurora_rcc_enable_pll() chip AURORA-7F";
        let (redacted, hits) = engine.redact_str(input).unwrap();
        assert!(hits.is_empty(), "{redacted}");
        assert_eq!(redacted, input);
    }

    #[test]
    fn secrets_ips_and_hosts_round_trip() {
        let mut engine = engine(RedactSection {
            internal_domains: vec!["corp".into()],
            ..RedactSection::default()
        });
        let input = "host fw.aurora.corp tftp 10.8.0.14 keep 127.0.0.1 key AKIAIOSFODNN7EXAMPLE and 2001:db8::1 see: also at 12:34:56";
        let (redacted, hits) = engine.redact_str(input).unwrap();
        assert!(!redacted.contains("fw.aurora.corp"));
        assert!(!redacted.contains("10.8.0.14"));
        assert!(redacted.contains("127.0.0.1"));
        assert!(!redacted.contains("AKIA"));
        assert!(!redacted.contains("2001:db8"));
        assert!(hits
            .iter()
            .any(|hit| hit.rule.as_deref() == Some("aws-access-key-id")));
        assert!(redacted.contains("see: also"));
        let sentence = "at 10.8.8.8. and 10.8.8.8.9 stays";
        let (punctuated, _) = engine.redact_str(sentence).unwrap();
        assert!(!punctuated.contains("at 10.8.8.8"));
        assert!(punctuated.contains("10.8.8.8.9 stays"), "{punctuated}");
        assert_eq!(engine.restore_str(&punctuated), sentence);
        assert!(redacted.contains("12:34:56"));
        assert_eq!(engine.restore_str(&redacted), input);
        let (plain, _) = engine
            .redact_str("example.com and the password is written out")
            .unwrap();
        assert_eq!(plain, "example.com and the password is written out");
    }

    #[test]
    fn generic_assignment_and_private_key() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let input = "api_key = \"supersecretvalue\"\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n";
        let (redacted, hits) = engine.redact_str(input).unwrap();
        assert!(!redacted.contains("supersecretvalue"));
        assert!(!redacted.contains("BEGIN PRIVATE KEY"));
        assert!(hits.iter().any(|hit| hit.category == Category::Secret));
        assert_eq!(engine.restore_str(&redacted), input);
    }

    #[test]
    fn json_values_secret_keys_and_labeled_passwords_are_redacted() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let input = br#"{"role":"user","content":"key AKIAIOSFODNN7EXAMPLE","AKIAIOSFODNN7EXAMPLE":"kept","password":"svcn-json-password-0001","token":"changeme","note":"plain text stays"}"#;
        let (out, hits) = engine.redact_bytes(input).unwrap();
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"), "{text}");
        assert!(!text.contains("svcn-json-password-0001"), "{text}");
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value.get("role").and_then(Value::as_str), Some("user"));
        let redacted_content = value.get("content").and_then(Value::as_str).unwrap();
        assert!(!redacted_content.contains("AKIA"));
        assert_eq!(value.get("token").and_then(Value::as_str), Some("changeme"));
        assert_eq!(
            value.get("note").and_then(Value::as_str),
            Some("plain text stays")
        );
        assert!(value.get("AKIAIOSFODNN7EXAMPLE").is_none());
        assert!(hits
            .iter()
            .any(|hit| hit.original == "svcn-json-password-0001"));
        let (restored, _) = engine.restore_bytes(&out, true);
        let restored_text = String::from_utf8(restored).unwrap();
        assert!(
            restored_text.contains("AKIAIOSFODNN7EXAMPLE"),
            "{restored_text}"
        );
        assert!(
            restored_text.contains("svcn-json-password-0001"),
            "{restored_text}"
        );
        assert!(
            restored_text.contains("key AKIAIOSFODNN7EXAMPLE"),
            "{restored_text}"
        );
    }

    /// Grok Build's session-title call and a later chat turn. Learned terms
    /// for the Responses field names must not rename keys or the values xAI
    /// matches on. A secret inside a string value is still masked.
    #[test]
    fn responses_fields_survive_schema_words_learned_as_name_terms() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: schema_words(),
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        let title = serde_json::json!({
            "model": "grok-4.7",
            "store": false,
            "temperature": 1,
            "max_output_tokens": 100,
            "stream": true,
            "prompt_cache_key": "synthetic-conv",
            "stream_tool_calls": true,
            "input": [
                {
                    "type": "message",
                    "role": "system",
                    "content": "Generate a short session title."
                },
                {
                    "type": "message",
                    "role": "user",
                    "content": "<user_query>\nSummarize the widget.\n</user_query> key AKIAIOSFODNN7EXAMPLE"
                }
            ],
            "tools": [{
                "type": "function",
                "name": "session_title",
                "description": "Generate the session title",
                "parameters": {
                    "type": "object",
                    "required": ["session_title"],
                    "properties": {
                        "session_title": {"type": "string", "description": "A short title"}
                    },
                    "additionalProperties": false
                }
            }],
            "tool_choice": {"type": "function", "name": "session_title"}
        });
        let chat = serde_json::json!({
            "model": "grok-4.7",
            "input": [
                {"type": "message", "role": "system", "content": "You are a coding agent."},
                {
                    "type": "message",
                    "role": "user",
                    "phase": "final_answer",
                    "content": [
                        {"type": "input_text", "text": "Look at the widget. key AKIAIOSFODNN7EXAMPLE"},
                        {"type": "input_text", "text": "second part"}
                    ]
                },
                {
                    "type": "reasoning",
                    "id": "r_synthetic",
                    "summary": [{"type": "summary_text", "text": "think"}],
                    "content": [{"type": "reasoning_text", "text": "raw thought"}],
                    "encrypted_content": "enc-synthetic"
                },
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "hi"}]
                },
                {
                    "type": "function_call",
                    "call_id": "call_synthetic",
                    "name": "run_terminal_command",
                    "arguments": "{\"cmd\":\"echo hi\"}"
                },
                {
                    "type": "function_call_output",
                    "call_id": "call_synthetic",
                    "output": "hi"
                },
                {"role": "user", "content": "plain question"}
            ],
            "tools": [{
                "type": "function",
                "name": "run_terminal_command",
                "description": "Run a command",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cmd": {"type": "string"}
                    }
                }
            }]
        });
        for (label, body) in [("title", title), ("chat", chat)] {
            let raw = serde_json::to_vec(&body).unwrap();
            let (out, _) = engine.redact_bytes(&raw).unwrap();
            let value: Value = serde_json::from_slice(&out).unwrap();
            let rendered = String::from_utf8(out).unwrap();
            assert!(
                !rendered.contains("AKIAIOSFODNN7EXAMPLE"),
                "{label}: {rendered}"
            );
            let items = value["input"].as_array().unwrap();
            let first = items[0].as_object().unwrap();
            assert_eq!(
                first.get("type").and_then(Value::as_str),
                Some("message"),
                "{label}"
            );
            assert_eq!(
                first.get("role").and_then(Value::as_str),
                Some("system"),
                "{label}"
            );
            assert!(first.contains_key("content"), "{label}");
            assert_fields_except_secrets(&body, &value);
        }
        let bare = br#"{"content":"hello only"}"#;
        let (out, _) = engine.redact_bytes(bare).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert!(value.get("type").is_none(), "{value}");
        assert!(value.get("role").is_none(), "{value}");
        assert!(value.get("content").is_some());
    }

    /// A learned term equal to a tool name, a term that is only a prefix of a
    /// tool name, and a term equal to a schema property. Names, ids, roles,
    /// enum tokens, and property names stay. Descriptions and tool inputs
    /// are still redacted. Placeholders stay out of charset-constrained fields.
    #[test]
    fn tool_names_and_schema_tokens_are_not_rewritten() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["Bash".into(), "mcp".into(), "command".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        let anthropic = serde_json::json!({
            "model": "claude-test",
            "system": "You use Bash carefully",
            "metadata": {"user_id": "Bash"},
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "use Bash marker AKIAIOSFODNN7EXAMPLE"},
                    {"type": "tool_result", "tool_use_id": "toolu_bash", "content": "saw Bash"}
                ]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "toolu_bash", "name": "Bash", "input": {
                        "command": "echo Bash",
                        "note": "Bash please"
                    }}
                ]}
            ],
            "tools": [
                {
                    "name": "Bash",
                    "description": "Bash for the tree",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "command": {
                                "type": "string",
                                "description": "Bash command",
                                "enum": ["Bash", "Read"]
                            }
                        },
                        "required": ["command"]
                    }
                },
                {
                    "name": "mcp__x__y",
                    "description": "mcp bridge",
                    "input_schema": {
                        "type": "object",
                        "properties": {"mcp": {"type": "string", "description": "mcp slot"}},
                        "required": ["mcp"]
                    }
                },
                {
                    "type": "custom",
                    "name": "Read",
                    "description": "Read a file",
                    "custom": {"name": "Read", "description": "nested Read"},
                    "input_schema": {"type": "object", "properties": {}}
                }
            ],
            "tool_choice": {"type": "tool", "name": "Bash", "cache_control": {"type": "ephemeral"}}
        });
        let chat = serde_json::json!({
            "model": "gpt-test",
            "messages": [
                {"role": "user", "content": "use Bash"},
                {"role": "assistant", "tool_calls": [{
                    "id": "call_bash",
                    "type": "function",
                    "function": {"name": "Bash", "arguments": "{\"cmd\":\"run Bash\"}"}
                }]},
                {"role": "tool", "tool_call_id": "call_bash", "content": "Bash said AKIAIOSFODNN7EXAMPLE"}
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "Bash",
                    "description": "Bash runner",
                    "parameters": {
                        "type": "object",
                        "properties": {"cmd": {"type": "string", "description": "the Bash cmd"}},
                        "required": ["cmd"]
                    }
                }
            }],
            "tool_choice": {"type": "function", "function": {"name": "mcp__x__y"}}
        });
        let responses = serde_json::json!({
            "model": "grok-test",
            "input": [
                {"type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": "use Bash"}
                ]},
                {"type": "function_call", "call_id": "call_bash", "name": "mcp__x__y", "arguments": "{\"cmd\":\"run Bash\"}"},
                {"type": "function_call_output", "call_id": "call_bash", "output": "done Bash"}
            ],
            "tools": [{
                "type": "function",
                "name": "Bash",
                "description": "Bash runner",
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"]
                }
            }]
        });
        let raw = serde_json::to_vec(&anthropic).unwrap();
        let (out, _) = engine.redact_bytes(&raw).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains("AKIA"), "{rendered}");
        assert_eq!(value["model"], "claude-test");
        assert_eq!(value["metadata"]["user_id"], "Bash");
        assert_eq!(value["messages"][0]["role"], "user");
        assert_eq!(value["messages"][0]["content"][0]["type"], "text");
        let text = value["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("Bash"), "{text}");
        assert!(!text.contains("AKIA"), "{text}");
        assert_eq!(
            value["messages"][0]["content"][1]["tool_use_id"],
            "toolu_bash"
        );
        let saw = value["messages"][0]["content"][1]["content"]
            .as_str()
            .unwrap();
        assert!(!saw.contains("Bash"), "{saw}");
        let call = &value["messages"][1]["content"][0];
        assert_eq!(call["type"], "tool_use");
        assert_eq!(call["id"], "toolu_bash");
        assert_eq!(call["name"], "Bash");
        assert!(tool_token_ok(call["name"].as_str().unwrap()));
        let echo = call["input"]["command"].as_str().unwrap();
        assert!(!echo.contains("Bash"), "{echo}");
        let note = call["input"]["note"].as_str().unwrap();
        assert!(!note.contains("Bash"), "{note}");
        assert_eq!(value["tools"][0]["name"], "Bash");
        assert!(tool_token_ok(value["tools"][0]["name"].as_str().unwrap()));
        let description = value["tools"][0]["description"].as_str().unwrap();
        assert!(!description.contains("Bash"), "{description}");
        assert_eq!(value["tools"][0]["input_schema"]["type"], "object");
        assert!(value["tools"][0]["input_schema"]["properties"]
            .get("command")
            .is_some());
        assert_eq!(
            value["tools"][0]["input_schema"]["properties"]["command"]["enum"][0],
            "Bash"
        );
        assert_eq!(value["tools"][0]["input_schema"]["required"][0], "command");
        let prop = value["tools"][0]["input_schema"]["properties"]["command"]["description"]
            .as_str()
            .unwrap();
        assert!(!prop.contains("Bash"), "{prop}");
        assert!(!prop.contains("command"), "{prop}");
        assert_eq!(value["tools"][1]["name"], "mcp__x__y");
        assert!(tool_token_ok(value["tools"][1]["name"].as_str().unwrap()));
        let bridge = value["tools"][1]["description"].as_str().unwrap();
        assert!(!bridge.contains("mcp"), "{bridge}");
        assert_eq!(value["tools"][1]["input_schema"]["required"][0], "mcp");
        assert!(value["tools"][1]["input_schema"]["properties"]
            .get("mcp")
            .is_some());
        assert_eq!(value["tools"][2]["name"], "Read");
        assert_eq!(value["tools"][2]["type"], "custom");
        assert_eq!(value["tools"][2]["custom"]["name"], "Read");
        assert_eq!(value["tool_choice"]["name"], "Bash");
        assert_eq!(value["tool_choice"]["cache_control"]["type"], "ephemeral");
        assert!(!rendered.contains("\"name\":\"@@sv:"), "{rendered}");
        assert!(!rendered.contains("\"tool_use_id\":\"@@sv:"), "{rendered}");

        let system = value["system"].as_str().unwrap();
        assert!(!system.contains("Bash"), "{system}");

        for (label, body) in [("chat", chat), ("responses", responses)] {
            let raw = serde_json::to_vec(&body).unwrap();
            let (out, _) = engine.redact_bytes(&raw).unwrap();
            let value: Value = serde_json::from_slice(&out).unwrap();
            let rendered = String::from_utf8(out).unwrap();
            assert!(!rendered.contains("AKIA"), "{label}: {rendered}");
            assert!(
                !rendered.contains("\"name\":\"@@sv:"),
                "{label}: {rendered}"
            );
            assert!(
                !rendered.contains("\"call_id\":\"@@sv:"),
                "{label}: {rendered}"
            );
            assert!(!rendered.contains("\"id\":\"@@sv:"), "{label}: {rendered}");
            if label == "chat" {
                assert_eq!(value["messages"][1]["tool_calls"][0]["id"], "call_bash");
                assert_eq!(
                    value["messages"][1]["tool_calls"][0]["function"]["name"],
                    "Bash"
                );
                assert_eq!(value["messages"][2]["tool_call_id"], "call_bash");
                let args = value["messages"][1]["tool_calls"][0]["function"]["arguments"]
                    .as_str()
                    .unwrap();
                assert!(!args.contains("Bash"), "{args}");
                assert_eq!(value["tools"][0]["function"]["name"], "Bash");
                assert_eq!(value["tool_choice"]["function"]["name"], "mcp__x__y");
                let tool_text = value["messages"][2]["content"].as_str().unwrap();
                assert!(!tool_text.contains("Bash"), "{tool_text}");
            } else {
                assert_eq!(value["input"][1]["name"], "mcp__x__y");
                assert_eq!(value["input"][1]["call_id"], "call_bash");
                assert_eq!(value["input"][2]["call_id"], "call_bash");
                let args = value["input"][1]["arguments"].as_str().unwrap();
                assert!(!args.contains("Bash"), "{args}");
                assert_eq!(value["tools"][0]["name"], "Bash");
                assert_eq!(value["tools"][0]["parameters"]["required"][0], "command");
                let output = value["input"][2]["output"].as_str().unwrap();
                assert!(!output.contains("Bash"), "{output}");
            }
        }
    }

    /// A response tool name is restored only when it is itself a placeholder.
    /// The original name is not replaced by a different secret that was
    /// redacted in a text field.
    #[test]
    fn response_tool_names_are_not_unmasked_into_another_secret() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["Bash".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        let request = br#"{"messages":[{"role":"user","content":"use Bash key AKIAIOSFODNN7EXAMPLE"}],"tools":[{"name":"Bash","description":"Bash tool"}]}"#;
        let (redacted, _) = engine.redact_bytes(request).unwrap();
        let redacted_text = String::from_utf8(redacted).unwrap();
        let bash_holder = engine.placeholder("Bash").unwrap().to_string();
        let key_holder = engine
            .placeholder("AKIAIOSFODNN7EXAMPLE")
            .unwrap()
            .to_string();
        assert_ne!(bash_holder, key_holder);
        let response = format!(
            r#"{{"role":"assistant","content":[{{"type":"tool_use","id":"toolu_bash","name":"Bash","input":{{"note":"{bash_holder}"}}}},{{"type":"tool_use","id":"toolu_read","name":"Read","input":{{"note":"{key_holder}"}}}},{{"type":"text","text":"echo {bash_holder}"}}]}}"#
        );
        let (restored, count) = engine.restore_bytes(response.as_bytes(), false);
        assert!(count >= 3, "{count}");
        let value: Value = serde_json::from_slice(&restored).unwrap();
        assert_eq!(value["content"][0]["name"], "Bash");
        assert_eq!(value["content"][0]["id"], "toolu_bash");
        assert_eq!(value["content"][0]["input"]["note"], "Bash");
        assert_eq!(value["content"][1]["name"], "Read");
        assert_eq!(value["content"][1]["input"]["note"], "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(value["content"][2]["text"], "echo Bash");
        assert!(
            redacted_text.contains("\"name\":\"Bash\""),
            "{redacted_text}"
        );
    }

    /// Learned symbols equal to protocol tokens. Free text loses them. Identifier
    /// slots keep them. Thinking text, metadata values, and other immutable
    /// free text refuse instead of forwarding the symbol.
    #[test]
    fn protocol_tokens_stay_when_a_learned_symbol_matches() {
        let words = [
            "adaptive",
            "enabled",
            "auto",
            "ephemeral",
            "user",
            "text",
            "medium",
            "high",
        ];
        let secrets = words
            .iter()
            .map(|word| SecretRule {
                name: format!("learned-symbol-{word}"),
                regex: format!(r"\b{word}\b"),
                action: None,
            })
            .collect();
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets,
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "temperature": 1,
            "service_tier": "auto",
            "thinking": {"type": "adaptive", "display": "enabled"},
            "stop_sequences": ["END"],
            "mcp_servers": [{"type": "stdio", "name": "adaptive"}],
            "system": "adaptive enabled auto ephemeral user text medium high",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "adaptive enabled auto ephemeral user text medium high"},
                    {"type": "thinking", "thinking": "ordinary note", "signature": "c2ln"},
                    {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"note": "adaptive"}},
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "enabled result"}
                ]
            }],
            "tools": [{
                "name": "Bash",
                "description": "adaptive tool",
                "cache_control": {"type": "ephemeral"},
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "enum": ["adaptive"], "description": "high detail"}
                    },
                    "required": ["command"]
                }
            }],
            "tool_choice": {"type": "tool", "name": "Bash"}
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["thinking"]["type"], "adaptive");
        assert_eq!(value["thinking"]["display"], "enabled");
        assert_eq!(value["service_tier"], "auto");
        assert_eq!(value["mcp_servers"][0]["name"], "adaptive");
        assert_eq!(value["messages"][0]["role"], "user");
        assert_eq!(value["messages"][0]["content"][0]["type"], "text");
        assert_eq!(value["messages"][0]["content"][1]["type"], "thinking");
        assert_eq!(
            value["messages"][0]["content"][1]["thinking"],
            "ordinary note"
        );
        assert_eq!(value["messages"][0]["content"][2]["name"], "Bash");
        assert_eq!(value["messages"][0]["content"][3]["tool_use_id"], "toolu_1");
        assert_eq!(value["tools"][0]["name"], "Bash");
        assert_eq!(value["tools"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(
            value["tools"][0]["input_schema"]["properties"]["command"]["enum"][0],
            "adaptive"
        );
        assert_eq!(value["tool_choice"]["name"], "Bash");
        let system = value["system"].as_str().unwrap();
        let text = value["messages"][0]["content"][0]["text"].as_str().unwrap();
        let note = value["messages"][0]["content"][2]["input"]["note"]
            .as_str()
            .unwrap();
        let result = value["messages"][0]["content"][3]["content"]
            .as_str()
            .unwrap();
        let description = value["tools"][0]["description"].as_str().unwrap();
        let prop = value["tools"][0]["input_schema"]["properties"]["command"]["description"]
            .as_str()
            .unwrap();
        for word in words {
            assert!(!system.contains(word), "system kept {word}: {system}");
            assert!(!text.contains(word), "text kept {word}: {text}");
            assert!(
                !description.contains(word) || word != "adaptive",
                "{description}"
            );
        }
        assert!(!note.contains("adaptive"), "{note}");
        assert!(!result.contains("enabled"), "{result}");
        assert!(!prop.contains("high"), "{prop}");
        assert!(tool_token_ok(value["tools"][0]["name"].as_str().unwrap()));

        let refused = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": "adaptive stays here",
                    "signature": "c2ln"
                }]
            }]
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&refused).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("thinking"), "{err}");
        assert!(!err.contains("adaptive"), "{err}");

        let metadata = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"user_id": "user"}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&metadata).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("metadata.user_id"), "{err}");

        let output_config = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "output_config": {"effort": "high"}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&output_config).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("output_config.effort"), "{err}");
        assert!(!err.contains("high"), "{err}");
    }

    #[test]
    fn extra_scalars_on_an_api_body_are_still_scanned() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            pii: PiiSection {
                personnummer: true,
                ..PiiSection::default()
            },
            ..RedactSection::default()
        });
        let mut body = serde_json::json!({
            "model": "leak-probe",
            "max_tokens": 32,
            "service_tier": "auto",
            "thinking": {"type": "adaptive"},
            "messages": [{"role": "user", "content": "ping"}],
            "echo_me": "note AKIASVCNCANARYKEY001",
            "input": "fläkt"
        });
        body.as_object_mut()
            .unwrap()
            .insert("personnummer".into(), Value::from(209903154475u64));
        let (out, hits) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("AKIASVCNCANARYKEY001"), "{text}");
        assert!(!text.contains("209903154475"), "{text}");
        assert_eq!(value["model"], "leak-probe");
        assert_eq!(value["service_tier"], "auto");
        assert_eq!(value["thinking"]["type"], "adaptive");
        assert_eq!(value["messages"][0]["content"], "ping");
        assert!(hits
            .iter()
            .any(|hit| hit.original == "AKIASVCNCANARYKEY001"));
        assert!(hits.iter().any(|hit| hit.original == "209903154475"));
    }

    #[test]
    fn keywords_redact_free_text_only_and_restore_in_sse() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            keywords_ignore_case: false,
            keyword_terms: vec!["adaptive".into(), "blue widget".into(), "widget".into()],
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "thinking": {"type": "enabled"},
            "messages": [{
                "role": "user",
                "content": "see the blue widget and AKIAIOSFODNN7EXAMPLE"
            }],
            "tools": [{"name": "Bash", "description": "adaptive helper"}]
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["thinking"]["type"], "enabled");
        assert_eq!(value["tools"][0]["name"], "Bash");
        assert_eq!(value["messages"][0]["role"], "user");
        let text = value["messages"][0]["content"].as_str().unwrap();
        assert!(!text.contains("blue widget"), "{text}");
        assert!(!text.contains("widget"), "{text}");
        assert!(!text.contains("AKIA"), "{text}");
        let description = value["tools"][0]["description"].as_str().unwrap();
        assert!(!description.contains("adaptive"), "{description}");
        let holder = engine.placeholder("blue widget").unwrap();
        let sse = format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"delta\":{{\"type\":\"text_delta\",\"text\":\"hold {holder}\"}}}}\n\n"
        );
        let mut restorer = stream::SseRestorer::new(engine.restore_map(), false);
        let restored = restorer.push(sse.as_bytes());
        let restored = restored + &restorer.finish();
        assert!(restored.contains("blue widget"), "{restored}");
        assert!(!restored.contains(holder), "{restored}");
    }

    #[test]
    fn keyword_or_vault_term_in_a_structural_field_is_refused() {
        let term = "zephyrmarkerqq";
        let mut keywords = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            ..RedactSection::default()
        });
        let tool_name = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"name": term, "description": "runs things"}]
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&tool_name).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("tools.0.name"), "{err}");
        assert!(err.contains("non-text"), "{err}");
        assert!(!err.contains(term), "{err}");

        let thinking = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{"type": "thinking", "thinking": format!("use {term}"), "signature": "sig"}]
            }]
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&thinking).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("thinking"), "{err}");
        assert!(!err.contains(term), "{err}");

        let mut secret_engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let secret = "AKIAIOSFODNN7EXAMPLE";
        secret_engine.redact_str(&format!("note {secret}")).unwrap();
        let named = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "mcp_servers": [{"name": secret, "type": "stdio"}]
        });
        let err = secret_engine
            .redact_bytes(&serde_json::to_vec(&named).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp_servers.0.name"), "{err}");
        assert!(!err.contains(secret), "{err}");

        let prose = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": format!("see {term}")}]
        });
        let (out, _) = keywords
            .redact_bytes(&serde_json::to_vec(&prose).unwrap())
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(term), "{text}");
    }

    #[test]
    fn a_vault_term_inside_a_well_formed_user_id_or_edit_type_is_not_refused() {
        let term = "c0ffee";
        let account = "11111111-1111-4111-8111-111111111111";
        let session = "22222222-2222-4222-8222-222222222222";
        let user_id = format!("user_{term}_account_{account}_session_{session}");
        let mut vault = Vault::ephemeral();
        vault
            .assign(term, Category::Secret, Some("stale-literal".into()))
            .unwrap();
        vault
            .assign("tool", Category::Secret, Some("stale-literal".into()))
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"user_id": user_id},
            "context_management": {"edits": [{"type": "clear_tool_uses_20250919"}]}
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["metadata"]["user_id"], body["metadata"]["user_id"]);
        assert_eq!(
            value["context_management"]["edits"][0]["type"],
            "clear_tool_uses_20250919"
        );

        let malformed_user = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"user_id": format!("note-{term}")}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&malformed_user).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("metadata.user_id"), "{err}");
        assert!(!err.contains(term), "{err}");

        let malformed_type = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "context_management": {"edits": [{"type": "clear_tool_uses"}]}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&malformed_type).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("context_management.edits.0.type"), "{err}");
        assert!(!err.contains("tool"), "{err}");

        let json_user =
            format!(r#"{{"device_id":"{term}","account_uuid":"","session_id":"{session}"}}"#);
        let json_body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"user_id": json_user}
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&json_body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["metadata"]["user_id"],
            json_body["metadata"]["user_id"]
        );

        let thinking = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": format!("use {term}"),
                    "signature": "c2ln"
                }]
            }]
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&thinking).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("thinking"), "{err}");
        assert!(!err.contains(term), "{err}");
    }

    #[test]
    fn a_keyword_inside_a_well_formed_user_id_or_edit_type_is_refused() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec!["account".into(), "clear".into()],
            ..RedactSection::default()
        });
        let user_id = "user_aa_account_11111111-1111-4111-8111-111111111111_session_22222222-2222-4222-8222-222222222222";
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"user_id": user_id}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("metadata.user_id"), "{err}");
        assert!(!err.contains("account"), "{err}");

        let edit = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "context_management": {"edits": [{"type": "clear_tool_uses_20250919"}]}
        });
        let err = engine
            .redact_bytes(&serde_json::to_vec(&edit).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("context_management.edits.0.type"), "{err}");
        assert!(!err.contains("clear"), "{err}");
    }

    fn tool_call_body(id: &str, tool_use_id: &str) -> Value {
        serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": [{
                    "type": "tool_use",
                    "id": id,
                    "name": "Read",
                    "input": {"path": "notes.txt"}
                }]},
                {"role": "user", "content": [{
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": "ok"
                }]}
            ]
        })
    }

    #[test]
    fn a_vault_term_inside_a_well_formed_tool_call_id_is_not_refused() {
        let secret = "c0ffee";
        let other = "n0tfac0r";
        let tool_id = format!("toolu_01{secret}A09q90qw90lq91");
        let result_id = format!("srvtoolu_01{other}HxbWnMRmbWyM");
        let mcp_id = "mcptoolu_014Q35RayjACSWkSj4X2yov1";
        let mut vault = Vault::ephemeral();
        vault
            .assign(secret, Category::Secret, Some("stale-literal".into()))
            .unwrap();
        vault
            .assign(other, Category::Identifier, Some("stale-literal".into()))
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                secrets: vec![SecretRule {
                    name: "synthetic-marker".into(),
                    regex: other.into(),
                    action: None,
                }],
                ..RedactSection::default()
            },
        )
        .unwrap();

        let body = tool_call_body(&tool_id, &tool_id);
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["messages"][1]["content"][0]["id"], tool_id);
        assert_eq!(value["messages"][2]["content"][0]["tool_use_id"], tool_id);

        let other_body = tool_call_body(&result_id, mcp_id);
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&other_body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["messages"][1]["content"][0]["id"], result_id);
        assert_eq!(value["messages"][2]["content"][0]["tool_use_id"], mcp_id);

        let malformed_id = tool_call_body(&format!("toolu_{secret}"), &tool_id);
        let err = engine
            .redact_bytes(&serde_json::to_vec(&malformed_id).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.1.content.0.id"), "{err}");
        assert!(err.contains("vault:secret"), "{err}");
        assert!(!err.contains(secret), "{err}");

        let malformed_result = tool_call_body(&tool_id, &format!("see {secret}"));
        let err = engine
            .redact_bytes(&serde_json::to_vec(&malformed_result).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.2.content.0.tool_use_id"), "{err}");
        assert!(err.contains("vault:secret"), "{err}");
        assert!(!err.contains(secret), "{err}");

        let prose = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": format!("see {secret}")}]
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&prose).unwrap())
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(secret), "{text}");
    }

    #[test]
    fn a_keyword_or_builtin_secret_in_a_tool_call_id_is_refused() {
        let keyword = "c0ffee";
        let mut keywords = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![keyword.into()],
            ..RedactSection::default()
        });
        let keyword_id = format!("toolu_{keyword}A09q90qw90lq9178");
        let keyword_body = tool_call_body(&keyword_id, &keyword_id);
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&keyword_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.1.content.0.id"), "{err}");
        assert!(err.contains("messages.2.content.0.tool_use_id"), "{err}");
        assert!(err.contains("keyword"), "{err}");
        assert!(!err.contains(keyword), "{err}");

        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut fresh = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let builtin_body = tool_call_body(secret, secret);
        let err = fresh
            .redact_bytes(&serde_json::to_vec(&builtin_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.1.content.0.id"), "{err}");
        assert!(err.contains("messages.2.content.0.tool_use_id"), "{err}");
        assert!(!err.contains(secret), "{err}");

        let symbol = "zephyrbuf";
        let mut learned = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "learned-symbol-zephyrbuf".into(),
                regex: r"zephyrbuf".into(),
                action: None,
            }],
            ..RedactSection::default()
        });
        let learned_id = format!("toolu_01{symbol}A09q90qw90lq");
        let learned_body = tool_call_body(&learned_id, &learned_id);
        let err = learned
            .redact_bytes(&serde_json::to_vec(&learned_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.1.content.0.id"), "{err}");
        assert!(err.contains("learned"), "{err}");
        assert!(!err.contains(symbol), "{err}");
    }

    /// Empty vault. A credential that has never been stored still refuses in
    /// immutable free text, and the bytes of that field are not rewritten.
    #[test]
    fn empty_vault_refuses_a_secret_in_mcp_command_or_thinking() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut fresh = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let mcp = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "mcp_servers": [{"name": "tools", "type": "stdio", "command": secret}]
        });
        let err = fresh
            .redact_bytes(&serde_json::to_vec(&mcp).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp_servers.0.command"), "{err}");
        assert!(err.contains("refused"), "{err}");
        assert!(!err.contains(secret), "{err}");

        let mut thinking = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let thought = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": format!("use {secret}"),
                    "signature": "c2ln"
                }]
            }]
        });
        let err = thinking
            .redact_bytes(&serde_json::to_vec(&thought).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.0.content.0.thinking"), "{err}");
        assert!(!err.contains(secret), "{err}");
    }

    #[test]
    fn empty_vault_refuses_a_learned_symbol_only_in_thinking() {
        let symbol = "zephyrbuf";
        let mut learned = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "learned-symbol-zephyrbuf".into(),
                regex: r"\bzephyrbuf\b".into(),
                action: None,
            }],
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": format!("see {symbol}"),
                    "signature": "c2ln"
                }]
            }]
        });
        let err = learned
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.0.content.0.thinking"), "{err}");
        assert!(!err.contains(symbol), "{err}");

        // The same symbol in an identifier slot is not a refusal.
        let mut names = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "learned-symbol-zephyrbuf".into(),
                regex: r"\bzephyrbuf\b".into(),
                action: None,
            }],
            ..RedactSection::default()
        });
        let tool = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"name": symbol, "description": "runs things"}]
        });
        let (out, _) = names
            .redact_bytes(&serde_json::to_vec(&tool).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["tools"][0]["name"], symbol);
    }

    #[test]
    fn a_provider_blob_with_a_keyword_shaped_run_is_forwarded() {
        // Five characters, the length that matched inside a real thinking
        // signature. `+` and `/` are base64 word boundaries. The string is
        // synthetic and is not a credential.
        let term = "qvark";
        let signature = format!("EqoBCkgI+{term}/ARABGA==");
        let redacted = format!("xx/{term}+yy==");
        let encrypted = format!("ab+{term}/cd==");
        let mut keywords = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "ordinary thought",
                        "signature": signature
                    },
                    {"type": "redacted_thinking", "data": redacted}
                ]
            }],
            "input": [{
                "type": "reasoning",
                "id": "rs_synthetic",
                "encrypted_content": encrypted,
                "summary": [{"type": "summary_text", "text": "plain summary"}]
            }]
        });
        let (out, _) = keywords
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["messages"][0]["content"][0]["signature"], signature);
        assert_eq!(
            value["messages"][0]["content"][0]["thinking"],
            "ordinary thought"
        );
        assert_eq!(value["messages"][0]["content"][1]["data"], redacted);
        assert_eq!(value["input"][0]["encrypted_content"], encrypted);
        let raw = String::from_utf8(out).unwrap();
        assert!(raw.contains(&signature), "{raw}");
        assert!(raw.contains(&redacted), "{raw}");
        assert!(raw.contains(&encrypted), "{raw}");

        // The same run in a readable field is still a refusal. A base64
        // shape is not an exemption.
        let thinking_text = format!("EqoB+{term}/Ckg==");
        let readable = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": thinking_text,
                    "signature": signature
                }]
            }]
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&readable).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.0.content.0.thinking"), "{err}");
        assert!(!err.contains("signature"), "{err}");
        assert!(!err.contains(term), "{err}");

        let tool_name = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"name": term, "description": "runs things"}]
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&tool_name).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("tools.0.name"), "{err}");
        assert!(err.contains("non-text"), "{err}");
        assert!(!err.contains(term), "{err}");

        let noted = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "metadata": {"note": format!("EqoB+{term}/Ckg==")}
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&noted).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("metadata.note"), "{err}");
        assert!(!err.contains(term), "{err}");

        // The ciphertext on the same object stays exempt. The summary is readable.
        let summary = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "input": [{
                "type": "reasoning",
                "encrypted_content": encrypted,
                "summary": [{"type": "summary_text", "text": format!("see {term}")}]
            }]
        });
        let err = keywords
            .redact_bytes(&serde_json::to_vec(&summary).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("input.0.summary.0.text"), "{err}");
        assert!(!err.contains("encrypted_content"), "{err}");
        assert!(!err.contains(term), "{err}");

        // `data` on a document is readable and is still masked.
        let document = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "document",
                    "source": {
                        "type": "text",
                        "media_type": "text/plain",
                        "data": format!("see {term} here")
                    }
                }]
            }]
        });
        let (out, _) = keywords
            .redact_bytes(&serde_json::to_vec(&document).unwrap())
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(term), "{text}");
    }

    /// Case, inflection, a `_` or camelCase edge, a newline, and a split
    /// across two text blocks used to reach the model. Signed thinking then
    /// echoed the configured word and the next request refused.
    #[test]
    fn qvark_variants_are_masked_before_they_reach_the_model() {
        let term = "qvark";
        let mut redactor = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "See Qvark, the qvarks, and qvark_init. myqvark stays."},
                    {"type": "text", "text": "getQvark says qv\narks"},
                    {"type": "text", "text": "prefix qv"},
                    {"type": "text", "text": "ark suffix"},
                    {"type": "text", "text": "q"},
                    {"type": "text", "text": "va"},
                    {"type": "text", "text": "rk"}
                ]
            }]
        });
        let (out, _) = redactor
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("myqvark"), "{text}");
        let stripped = text.replace("myqvark", "");
        assert!(!stripped.contains(term), "{text}");
        assert!(!stripped.contains("Qvark"), "{text}");
        assert!(!stripped.contains("qvarks"), "{text}");
        assert!(!text.contains("qvark_init"), "{text}");
        assert!(!text.contains("getQvark"), "{text}");
        assert!(!text.contains("qv\narks"), "{text}");
        let value: Value = serde_json::from_slice(text.as_bytes()).unwrap();
        let blocks = value["messages"][0]["content"].as_array().unwrap();
        let joined: String = blocks[2..]
            .iter()
            .map(|block| block["text"].as_str().unwrap_or(""))
            .collect();
        assert!(joined.contains("@@sv:"), "{joined}");
        assert!(!joined.contains("qv"), "{joined}");
        assert!(!joined.contains("ark"), "{joined}");

        let mut short = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec!["tool".into()],
            ..RedactSection::default()
        });
        let short_body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "use tool_use and the tool"}]
        });
        let (short_out, _) = short
            .redact_bytes(&serde_json::to_vec(&short_body).unwrap())
            .unwrap();
        let short_text = String::from_utf8(short_out).unwrap();
        assert!(short_text.contains("tool_use"), "{short_text}");
        assert!(!short_text.contains("the tool"), "{short_text}");
    }

    #[test]
    fn poisoned_thinking_is_refused_and_an_older_turn_can_be_dropped() {
        let term = "qvark";
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("use {term}"), "signature": "sig-old"},
                    {"type": "text", "text": "done"}
                ]},
                {"role": "user", "content": "next"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("again {term}"), "signature": "sig-new"},
                    {"type": "text", "text": "still"}
                ]}
            ]
        });
        let mut refused = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            ..RedactSection::default()
        });
        let err = refused
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("messages.1.content.0.thinking"), "{err}");
        assert!(err.contains("messages.3.content.0.thinking"), "{err}");
        assert!(!err.contains(term), "{err}");

        let mut dropping = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            drop_poisoned_thinking: true,
            ..RedactSection::default()
        });
        let err = dropping
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap_err()
            .to_string();
        assert_eq!(dropping.dropped_thinking(), 1);
        assert!(err.contains("messages.3.content.0.thinking"), "{err}");
        assert!(!err.contains("messages.1.content.0.thinking"), "{err}");
        assert!(!err.contains(term), "{err}");

        let older_only = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("use {term}"), "signature": "sig-old"},
                    {"type": "text", "text": "done"}
                ]},
                {"role": "user", "content": "next"}
            ]
        });
        let (out, _) = dropping
            .redact_bytes(&serde_json::to_vec(&older_only).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        let blocks = value["messages"][1]["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0]["type"], "text");
        assert!(!String::from_utf8(out).unwrap().contains(term));
    }

    fn engine_with_thinking_terms(drop_poisoned_thinking: bool) -> Engine {
        let mut vault = Vault::ephemeral();
        vault
            .assign(
                "zephyrvaultterm",
                Category::Secret,
                Some("vault-literal".into()),
            )
            .unwrap();
        vault
            .assign("zephyrcode", Category::Codename, Some("code-name".into()))
            .unwrap();
        Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                keyword_terms: vec!["qvark".into()],
                secrets: vec![SecretRule {
                    name: "learned-symbol-zephyrbuf".into(),
                    regex: r"\bzephyrbuf\b".into(),
                    action: None,
                }],
                drop_poisoned_thinking,
                ..RedactSection::default()
            },
        )
        .unwrap()
    }

    /// The drop check and the refusal check for thinking text are one predicate.
    /// A learned symbol or a secret span has to count for both.
    #[test]
    fn thinking_drop_predicate_matches_the_refusal_predicate() {
        let paths = [
            "messages.0.content.0.thinking",
            "messages.1.content.1.thinking",
            "messages.3.content.0.thinking",
        ];
        for path in paths {
            assert!(matches!(seal_policy(path), SealPolicy::Strict), "{path}");
        }
        let samples = [
            ("keyword", "use qvark here", true),
            ("vault", "see zephyrvaultterm", true),
            ("learned", "see zephyrbuf", true),
            ("secret", "use AKIAIOSFODNN7EXAMPLE", true),
            ("codename", "see zephyrcode", false),
            ("plain", "ordinary note", false),
            ("empty", "", false),
        ];
        for (label, text, expect) in samples {
            let mut engine = engine_with_thinking_terms(true);
            let block = serde_json::json!({
                "type": "thinking",
                "thinking": text,
                "signature": "sig"
            });
            let dropped = engine.poisoned_thinking_block(&block);
            assert_eq!(dropped, expect, "{label}");
            for path in paths {
                engine.concealed_paths.clear();
                engine.note_sealed(text, path, seal_policy(path));
                let refused = !engine.concealed_paths.is_empty();
                assert_eq!(dropped, refused, "{label} {path}");
            }
        }
        let mut engine = engine_with_thinking_terms(true);
        let prose = serde_json::json!({"type": "text", "text": "use qvark here"});
        assert!(!engine.poisoned_thinking_block(&prose));
    }

    /// An older thinking block that holds a learned symbol or a builtin secret
    /// is dropped when the switch is on, and refused when it is off. The latest
    /// assistant turn stays refused. A keyword in an older turn is still dropped.
    #[test]
    fn older_thinking_with_a_learned_symbol_or_secret_is_dropped() {
        let symbol = "zephyrbuf";
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let keyword = "qvark";
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("use {keyword}"), "signature": "sig-keyword"},
                    {"type": "thinking", "thinking": format!("see {symbol}"), "signature": "sig-learned"},
                    {"type": "text", "text": "done"}
                ]},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("use {secret}"), "signature": "sig-secret"}
                ]},
                {"role": "user", "content": "next"}
            ]
        });
        let bytes = serde_json::to_vec(&body).unwrap();

        let mut off = engine_with_thinking_terms(false);
        let err = off.redact_bytes(&bytes).unwrap_err().to_string();
        assert!(err.contains("refused"), "{err}");
        assert!(err.contains("thinking"), "{err}");
        assert!(!err.contains(keyword), "{err}");
        assert!(!err.contains(symbol), "{err}");
        assert!(!err.contains(secret), "{err}");
        assert_eq!(off.dropped_thinking(), 0);

        let mut on = engine_with_thinking_terms(true);
        let (out, _) = on.redact_bytes(&bytes).unwrap();
        assert_eq!(on.dropped_thinking(), 3);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(keyword), "{text}");
        assert!(!text.contains(symbol), "{text}");
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains("sig-keyword"), "{text}");
        assert!(!text.contains("sig-learned"), "{text}");
        assert!(!text.contains("sig-secret"), "{text}");
        let value: Value = serde_json::from_str(&text).unwrap();
        let kept = value["messages"][1]["content"].as_array().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["type"], "text");
        assert_eq!(kept[0]["text"], "done");
        let emptied = value["messages"][2]["content"].as_array().unwrap();
        assert_eq!(emptied.len(), 1);
        assert_eq!(emptied[0]["type"], "text");
        assert_eq!(emptied[0]["text"], "");

        let latest = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("see {symbol}"), "signature": "sig-old"},
                    {"type": "text", "text": "done"}
                ]},
                {"role": "user", "content": "next"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("again {symbol}"), "signature": "sig-new"},
                    {"type": "text", "text": "still"}
                ]}
            ]
        });
        let mut latest_engine = engine_with_thinking_terms(true);
        let err = latest_engine
            .redact_bytes(&serde_json::to_vec(&latest).unwrap())
            .unwrap_err()
            .to_string();
        assert_eq!(latest_engine.dropped_thinking(), 1);
        assert!(err.contains("messages.3.content.0.thinking"), "{err}");
        assert!(!err.contains("messages.1.content.0.thinking"), "{err}");
        assert!(!err.contains(symbol), "{err}");
    }

    fn tool_token_ok(name: &str) -> bool {
        (1..=128).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    }

    /// An email is not a sealed hit until an earlier field in the same request
    /// stores it. The drop runs before that store, so the older thinking block
    /// used to be refused instead of removed.
    #[test]
    fn a_term_vaulted_mid_request_drops_later_thinking() {
        let term = "ada@example.com";
        let signature = "sig-midvault";
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 16,
            "messages": [
                {"role": "user", "content": format!("mail {term} please")},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("note {term}"), "signature": signature},
                    {"type": "text", "text": "done"}
                ]},
                {"role": "user", "content": "next"}
            ]
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut off = engine(RedactSection {
            internal_domains: Vec::new(),
            drop_poisoned_thinking: false,
            ..RedactSection::default()
        });
        let err = off.redact_bytes(&bytes).unwrap_err().to_string();
        assert!(err.contains("messages.1.content.0.thinking"), "{err}");
        assert!(err.contains("refused"), "{err}");
        assert!(!err.contains(term), "{err}");

        let mut on = engine(RedactSection {
            internal_domains: Vec::new(),
            drop_poisoned_thinking: true,
            ..RedactSection::default()
        });
        let (out, _) = on.redact_bytes(&bytes).unwrap();
        assert!(on.dropped_thinking() >= 1);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(term), "{text}");
        assert!(!text.contains(signature), "{text}");
        let value: Value = serde_json::from_str(&text).unwrap();
        let kept = value["messages"][1]["content"].as_array().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["type"], "text");
        assert_eq!(kept[0]["text"], "done");
    }

    #[test]
    fn refusal_names_the_reason_and_kind_without_the_term() {
        let term = "zephyrdropoffmarkerqq";
        let term_len = term.chars().count().to_string();
        let body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "done"},
                    {"type": "thinking", "thinking": format!("see {term}"), "signature": "sig-dropoff"}
                ]},
                {"role": "user", "content": "next"}
            ]
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut off = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            drop_poisoned_thinking: false,
            ..RedactSection::default()
        });
        let err = off.redact_bytes(&bytes).unwrap_err().to_string();
        // The proxy logs this suffix and returns it as the 400 body.
        let logged = err
            .strip_prefix("refused: ")
            .expect("refusal prefix")
            .to_string();
        for text in [&err, &logged] {
            assert!(text.contains("messages.1.content.1.thinking"), "{text}");
            assert!(text.contains("drop off"), "{text}");
            assert!(text.contains("keyword"), "{text}");
            assert!(
                text.contains("[redact] drop_poisoned_thinking = true"),
                "{text}"
            );
            assert!(text.contains(".symveil.toml"), "{text}");
            assert!(!text.contains(term), "{text}");
            assert!(!text.contains(&term_len), "{text}");
            assert!(!text.contains("@@sv:"), "{text}");
        }

        let latest = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("see {term}"), "signature": "sig-latest"}
                ]}
            ]
        });
        let mut latest_engine = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            drop_poisoned_thinking: true,
            ..RedactSection::default()
        });
        let err = latest_engine
            .redact_bytes(&serde_json::to_vec(&latest).unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("latest assistant turn (not droppable)"),
            "{err}"
        );
        assert!(err.contains("keyword"), "{err}");
        assert!(!err.contains("drop off"), "{err}");
        assert!(!err.contains("drop_poisoned_thinking = true"), "{err}");
        assert!(!err.contains(term), "{err}");

        let secret = "AKIAIOSFODNN7EXAMPLE";
        let secret_body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": format!("use {secret}"), "signature": "sig-secret"}
                ]},
                {"role": "user", "content": "next"}
            ]
        });
        let mut secret_engine = engine(RedactSection {
            internal_domains: Vec::new(),
            drop_poisoned_thinking: false,
            ..RedactSection::default()
        });
        let err = secret_engine
            .redact_bytes(&serde_json::to_vec(&secret_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("drop off"), "{err}");
        assert!(err.contains("secret:aws-access-key-id"), "{err}");
        assert!(!err.contains(secret), "{err}");
        assert!(!err.contains(&secret.len().to_string()), "{err}");
        if let Some(placeholder) = secret_engine.placeholder(secret) {
            assert!(!err.contains(placeholder), "{err}");
        }

        let symbol = "zephyrbuf";
        let mut learned = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "learned-symbol-zephyrbuf".into(),
                regex: r"\bzephyrbuf\b".into(),
                action: None,
            }],
            drop_poisoned_thinking: false,
            ..RedactSection::default()
        });
        let learned_body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [{
                    "type": "thinking",
                    "thinking": format!("see {symbol}"),
                    "signature": "sig-learned"
                }]},
                {"role": "user", "content": "next"}
            ]
        });
        let err = learned
            .redact_bytes(&serde_json::to_vec(&learned_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("drop off"), "{err}");
        assert!(err.contains("; learned)"), "{err}");
        assert!(!err.contains("learned-symbol-zephyrbuf"), "{err}");
        assert!(!err.contains(symbol), "{err}");

        let mut named = engine(RedactSection {
            internal_domains: Vec::new(),
            keyword_terms: vec![term.into()],
            ..RedactSection::default()
        });
        let tool = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"name": term, "description": "runs things"}]
        });
        let err = named
            .redact_bytes(&serde_json::to_vec(&tool).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("tools.0.name"), "{err}");
        assert!(err.contains("not a thinking field"), "{err}");
        assert!(err.contains("keyword"), "{err}");
        assert!(!err.contains(term), "{err}");

        let mut user_rule = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "widget-token".into(),
                regex: "n0t-a-user-secret-value".into(),
                action: None,
            }],
            ..RedactSection::default()
        });
        let custom = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": "see n0t-a-user-secret-value",
                    "signature": "sig-custom"
                }]
            }]
        });
        let err = user_rule
            .redact_bytes(&serde_json::to_vec(&custom).unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("latest assistant turn (not droppable)"),
            "{err}"
        );
        assert!(err.contains("; secret)"), "{err}");
        assert!(!err.contains("widget-token"), "{err}");
        assert!(!err.contains("n0t-a-user-secret-value"), "{err}");

        let mut vault = Vault::ephemeral();
        vault
            .assign(
                "build.internal",
                Category::Hostname,
                Some("hostname".into()),
            )
            .unwrap();
        let placeholder = vault.placeholder("build.internal").unwrap().to_string();
        let mut host = Engine::new(
            vault,
            &RedactSection {
                internal_domains: vec!["internal".into()],
                drop_poisoned_thinking: false,
                ..RedactSection::default()
            },
        )
        .unwrap();
        let host_body = serde_json::json!({
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "continue"},
                {"role": "assistant", "content": [{
                    "type": "thinking",
                    "thinking": "see build.internal",
                    "signature": "sig-host"
                }]},
                {"role": "user", "content": "next"}
            ]
        });
        let err = host
            .redact_bytes(&serde_json::to_vec(&host_body).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("drop off"), "{err}");
        assert!(err.contains("vault:hostname"), "{err}");
        assert!(err.contains("drop_poisoned_thinking = true"), "{err}");
        assert!(!err.contains("build.internal"), "{err}");
        assert!(!err.contains(&placeholder), "{err}");
        assert!(!err.contains("14"), "{err}");
    }

    #[test]
    fn a_one_character_vault_literal_does_not_rename_type_or_role() {
        let mut vault = Vault::ephemeral();
        vault
            .assign("e", Category::Secret, Some("short-literal".into()))
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let body = br#"{"type":"sys","role":"sys","id":"ok","qty":"ok"}"#;
        let (out, _) = engine.redact_bytes(body).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["type"], "sys");
        assert_eq!(value["role"], "sys");
        assert_eq!(value["id"], "ok");
        assert_eq!(value["qty"], "ok");
    }

    #[test]
    fn a_name_term_redacts_values_and_does_not_rename_the_key() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["Exempla".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        let body = br#"{"Exempla":"kept","note":"Exempla widget"}"#;
        let (out, _) = engine.redact_bytes(body).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["Exempla"], "kept");
        let note = value["note"].as_str().unwrap();
        assert!(!note.contains("Exempla"), "{note}");
    }

    #[test]
    fn a_vault_literal_redacts_values_and_does_not_rename_the_key() {
        let mut vault = Vault::ephemeral();
        vault
            .assign("content", Category::Secret, Some("word-literal".into()))
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let body = br#"{"content":"kept-value","note":"see content here","type":"message"}"#;
        let (out, _) = engine.redact_bytes(body).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["content"], "kept-value");
        assert_eq!(value["type"], "message");
        let note = value["note"].as_str().unwrap();
        assert!(!note.contains("content"), "{note}");
    }

    #[test]
    fn a_user_secret_rule_does_not_rename_a_json_key() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "widget-token".into(),
                regex: "n0t-a-token-db-pass".into(),
                action: None,
            }],
            ..RedactSection::default()
        });
        let body = br#"{"n0t-a-token-db-pass":"kept","note":"use n0t-a-token-db-pass"}"#;
        let (out, _) = engine.redact_bytes(body).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["n0t-a-token-db-pass"], "kept");
        let note = value["note"].as_str().unwrap();
        assert!(!note.contains("n0t-a-token-db-pass"), "{note}");
    }

    #[test]
    fn a_builtin_secret_inside_a_longer_json_key_is_not_rewritten() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let body = br#"{"prefix_AKIAIOSFODNN7EXAMPLE":"kept","note":"plain"}"#;
        let (out, _) = engine.redact_bytes(body).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["prefix_AKIAIOSFODNN7EXAMPLE"], "kept");
        assert_eq!(value["note"], "plain");
        assert!(value.get("AKIAIOSFODNN7EXAMPLE").is_none());
    }

    fn schema_words() -> Vec<String> {
        [
            "type",
            "role",
            "content",
            "text",
            "message",
            "system",
            "input",
            "user",
            "assistant",
            "model",
            "name",
            "tools",
            "function",
            "output",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn assert_fields_except_secrets(before: &Value, after: &Value) {
        match (before, after) {
            (Value::Object(left), Value::Object(right)) => {
                assert_eq!(left.len(), right.len(), "{left:?} vs {right:?}");
                for (key, child) in left {
                    let found = right
                        .get(key)
                        .unwrap_or_else(|| panic!("missing field {key} in {right:?}"));
                    assert_fields_except_secrets(child, found);
                }
            }
            (Value::Array(left), Value::Array(right)) => {
                assert_eq!(left.len(), right.len());
                for (left, right) in left.iter().zip(right.iter()) {
                    assert_fields_except_secrets(left, right);
                }
            }
            (Value::String(left), Value::String(right)) => {
                if left.contains("AKIAIOSFODNN7EXAMPLE") {
                    assert!(!right.contains("AKIA"), "{right}");
                } else {
                    assert_eq!(left, right);
                }
            }
            _ => assert_eq!(before, after),
        }
    }

    #[test]
    fn json_labels_that_are_not_assignments_skip_the_probe_without_changing_bytes() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["Qxvlig".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        let input = br#"{"password":"svcn-json-password-0001","FOO_TOKEN":"abcdEFGHijkl","SERVICE_KEY":"notarealkey0001","note":"Qxvlig stays a term","content":"plain text stays"}"#;
        let (out, hits) = engine.redact_bytes(input).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("svcn-json-password-0001"), "{text}");
        assert!(!text.contains("abcdEFGHijkl"), "{text}");
        assert!(!text.contains("notarealkey0001"), "{text}");
        assert!(!text.contains("Qxvlig"), "{text}");
        assert_eq!(
            value.get("content").and_then(Value::as_str),
            Some("plain text stays")
        );
        assert!(hits
            .iter()
            .any(|hit| hit.original == "svcn-json-password-0001"));
        assert!(hits.iter().any(|hit| hit.original == "abcdEFGHijkl"));
        assert!(hits.iter().any(|hit| hit.original == "notarealkey0001"));
        assert!(hits.iter().any(|hit| hit.original == "Qxvlig"));
    }

    #[test]
    fn json_number_text_is_scanned() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            pii: PiiSection {
                personnummer: true,
                ..PiiSection::default()
            },
            ..RedactSection::default()
        });
        let input = br#"{"personnummer":209903154475,"count":3}"#;
        let (out, hits) = engine.redact_bytes(input).unwrap();
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(!text.contains("209903154475"), "{text}");
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value.get("count").and_then(Value::as_u64), Some(3));
        assert!(value.get("personnummer").and_then(Value::as_str).is_some());
        assert!(hits.iter().any(|hit| hit.original == "209903154475"));
        let placeholder = value.get("personnummer").and_then(Value::as_str).unwrap();
        assert_eq!(engine.restore_str(placeholder), "209903154475");
    }

    #[test]
    fn vault_secret_with_quote_round_trips_inside_json() {
        let mut vault = Vault::ephemeral();
        vault
            .assign("p@ss\"word12", Category::Secret, Some("literal".into()))
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap();
        let input = br#"{"role":"user","content":"see p@ss\"word12"}"#;
        let (out, hits) = engine.redact_bytes(input).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        let redacted_content = value.get("content").and_then(Value::as_str).unwrap();
        assert!(!redacted_content.contains("p@ss"));
        assert!(hits.iter().any(|hit| hit.category == Category::Secret));
        let (restored, _) = engine.restore_bytes(&out, true);
        let restored_value: Value = serde_json::from_slice(&restored).unwrap();
        assert_eq!(
            restored_value.get("content").and_then(Value::as_str),
            Some("see p@ss\"word12")
        );
    }

    #[test]
    fn prose_password_is_not_a_secret() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let input = "the password is not an assignment";
        let (redacted, hits) = engine.redact_str(input).unwrap();
        assert!(hits.is_empty());
        assert_eq!(redacted, input);
    }

    #[test]
    fn config_without_action_redacts_like_the_historical_default() {
        let legacy = RedactSection {
            internal_domains: vec!["corp".into()],
            secrets: vec![SecretRule {
                name: "acme".into(),
                regex: r"\bacme_live_[A-Za-z0-9]{8,}\b".into(),
                action: None,
            }],
            ..RedactSection::default()
        };
        let parsed = Config::parse(
            r#"
            [redact]
            internal_domains = ["corp"]

            [[redact.secrets]]
            name = "acme"
            regex = '\bacme_live_[A-Za-z0-9]{8,}\b'
            "#,
        )
        .unwrap()
        .redact;
        assert_eq!(parsed.mode, Mode::Enforce);
        assert!(parsed.secrets[0].action.is_none());
        assert!(parsed.builtin_actions.is_empty());
        assert!(parsed.category_actions.is_empty());

        let mut left = engine(legacy);
        let mut right = engine(parsed);
        let input = "host fw.aurora.corp tftp 10.8.0.14 keep 127.0.0.1 key AKIAIOSFODNN7EXAMPLE token acme_live_abcdefghij";
        let (left_text, left_hits) = left.redact_str(input).unwrap();
        let (right_text, right_hits) = right.redact_str(input).unwrap();
        assert_ne!(left_text, right_text);
        assert_eq!(left_hits.len(), right_hits.len());
        for (left_hit, right_hit) in left_hits.iter().zip(&right_hits) {
            assert_eq!(left_hit.action, Action::Redact);
            assert_eq!(right_hit.action, Action::Redact);
            assert_eq!(left_hit.original, right_hit.original);
            assert_ne!(left_hit.placeholder, right_hit.placeholder);
            assert_eq!(left_hit.rule, right_hit.rule);
            assert_eq!(left_hit.category, right_hit.category);
        }
        assert_eq!(left.restore_str(&left_text), input);
        assert_eq!(right.restore_str(&right_text), input);
        assert!(!left_text.contains("AKIA"));
        assert!(!left_text.contains("acme_live_abcdefghij"));
        assert!(!left_text.contains("fw.aurora.corp"));
        assert!(!left_text.contains("10.8.0.14"));
        assert!(left_text.contains("127.0.0.1"));
    }

    #[test]
    fn warn_forwards_the_value_and_does_not_vault_it() {
        let secret = "widget_tok_abcd1234";
        let mut engine = engine(widget_rule(Some(Action::Warn)));
        let input = format!("token {secret}");
        let (out, hits) = engine.redact_str(&input).unwrap();
        assert_eq!(out, input);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].action, Action::Warn);
        assert_eq!(hits[0].rule.as_deref(), Some("widget-token"));
        assert!(hits[0].placeholder.is_empty());
        assert!(engine.placeholder(secret).is_none());
        assert!(!match_label(&hits[0]).contains(secret));
    }

    #[test]
    fn block_keeps_the_text_and_the_message_omits_the_secret() {
        let secret = "widget_tok_abcd1234";
        let mut engine = engine(widget_rule(Some(Action::Block)));
        let input = format!("token {secret} and AKIAIOSFODNN7EXAMPLE");
        let (out, hits) = engine.redact_str(&input).unwrap();
        assert_eq!(out, input);
        assert!(hits.iter().all(|hit| hit.action == Action::Block));
        assert!(hits
            .iter()
            .any(|hit| hit.rule.as_deref() == Some("widget-token")));
        assert!(engine.placeholder(secret).is_none());
        assert!(engine.placeholder("AKIAIOSFODNN7EXAMPLE").is_none());
        let message = block_message(&hits);
        assert!(!message.contains(secret));
        assert!(!message.contains("AKIA"));
        assert!(message.contains("widget-token"));
    }

    #[test]
    fn warn_and_redact_apply_to_the_same_text() {
        let mut engine = engine(widget_rule(Some(Action::Warn)));
        let input = "key AKIAIOSFODNN7EXAMPLE token widget_tok_abcd1234";
        let (out, hits) = engine.redact_str(input).unwrap();
        assert!(out.contains("widget_tok_abcd1234"), "{out}");
        assert!(!out.contains("AKIA"), "{out}");
        assert!(hits.iter().any(|hit| hit.action == Action::Warn));
        assert!(hits.iter().any(|hit| hit.action == Action::Redact));
        assert_eq!(engine.restore_str(&out), input);
    }

    #[test]
    fn category_defaults_and_explicit_rule_actions() {
        let mut engine = engine(RedactSection {
            internal_domains: vec!["corp".into()],
            category_actions: HashMap::from([
                ("ip".into(), Action::Warn),
                ("hostname".into(), Action::Block),
                ("secret".into(), Action::Block),
            ]),
            secrets: vec![SecretRule {
                name: "widget-token".into(),
                regex: r"\bwidget_tok_[A-Za-z0-9]{8}\b".into(),
                action: Some(Action::Redact),
            }],
            ..RedactSection::default()
        });
        let (out, hits) = engine
            .redact_str("see 10.1.2.3 token widget_tok_abcd1234")
            .unwrap();
        assert!(out.contains("10.1.2.3"), "{out}");
        assert!(!out.contains("widget_tok_abcd1234"), "{out}");
        assert!(hits
            .iter()
            .any(|hit| hit.action == Action::Warn && hit.category == Category::Ip));
        assert!(hits.iter().any(|hit| {
            hit.action == Action::Redact && hit.rule.as_deref() == Some("widget-token")
        }));
        assert_eq!(
            engine.restore_str(&out),
            "see 10.1.2.3 token widget_tok_abcd1234"
        );

        let blocked = "key AKIAIOSFODNN7EXAMPLE";
        let (out, hits) = engine.redact_str(blocked).unwrap();
        assert_eq!(out, blocked);
        assert!(hits.iter().all(|hit| hit.action == Action::Block));

        let host = "db.payments.corp";
        let (out, hits) = engine.redact_str(host).unwrap();
        assert_eq!(out, host);
        assert!(hits
            .iter()
            .any(|hit| hit.rule.as_deref() == Some("internal-hostname")));
        assert!(hits.iter().all(|hit| hit.action == Action::Block));
    }

    #[test]
    fn observe_mode_warns_even_when_the_rule_blocks() {
        let mut engine = engine(RedactSection {
            mode: Mode::Observe,
            internal_domains: Vec::new(),
            builtin_actions: HashMap::from([("aws-access-key-id".into(), Action::Block)]),
            ..RedactSection::default()
        });
        let input = "key AKIAIOSFODNN7EXAMPLE";
        let (out, hits) = engine.redact_str(input).unwrap();
        assert_eq!(out, input);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].action, Action::Warn);
        assert_eq!(hits[0].rule.as_deref(), Some("aws-access-key-id"));
        assert!(engine.placeholder("AKIAIOSFODNN7EXAMPLE").is_none());
    }

    #[test]
    fn block_wins_when_a_wider_span_covers_the_same_bytes() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            category_actions: HashMap::from([("secret".into(), Action::Warn)]),
            builtin_actions: HashMap::from([("aws-access-key-id".into(), Action::Block)]),
            ..RedactSection::default()
        });
        let input = "api_key = \"AKIAIOSFODNN7EXAMPLE\"";
        let (out, hits) = engine.redact_str(input).unwrap();
        assert_eq!(out, input);
        assert!(contains_block(&hits), "{hits:?}");
        assert!(hits.iter().any(|hit| {
            hit.rule.as_deref() == Some("aws-access-key-id") && hit.action == Action::Block
        }));
        assert!(engine.placeholder("AKIAIOSFODNN7EXAMPLE").is_none());

        let body = serde_json::to_vec(&serde_json::json!({"content": input})).unwrap();
        let (bytes, hits) = engine.redact_bytes(&body).unwrap();
        assert_eq!(bytes, body);
        assert!(contains_block(&hits));
        let rendered = String::from_utf8_lossy(&bytes);
        assert!(rendered.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!rendered.contains("@@sv:"));

        let mut explicit = Engine::new(
            Vault::ephemeral(),
            &RedactSection {
                internal_domains: Vec::new(),
                secrets: vec![SecretRule {
                    name: "also-aws".into(),
                    regex: r"\bAKIA[0-9A-Z]{16}\b".into(),
                    action: Some(Action::Block),
                }],
                ..RedactSection::default()
            },
        )
        .unwrap();
        let bare = "key AKIAIOSFODNN7EXAMPLE";
        let (out, hits) = explicit.redact_str(bare).unwrap();
        assert_eq!(out, bare);
        assert!(hits
            .iter()
            .any(|hit| { hit.rule.as_deref() == Some("also-aws") && hit.action == Action::Block }));
        assert!(explicit.placeholder("AKIAIOSFODNN7EXAMPLE").is_none());
    }

    #[test]
    fn builtin_private_key_can_block_while_another_builtin_redacts() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            builtin_actions: HashMap::from([("private-key".into(), Action::Block)]),
            ..RedactSection::default()
        });
        let pem = "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----";
        let (out, hits) = engine.redact_str(pem).unwrap();
        assert_eq!(out, pem);
        assert!(hits.iter().any(|hit| {
            hit.rule.as_deref() == Some("private-key") && hit.action == Action::Block
        }));
        assert!(!block_message(&hits).contains("not-a-real-key"));

        let (redacted, hits) = engine.redact_str("key AKIAIOSFODNN7EXAMPLE").unwrap();
        assert!(!redacted.contains("AKIA"));
        assert!(hits.iter().all(|hit| hit.action == Action::Redact));
        assert_eq!(engine.restore_str(&redacted), "key AKIAIOSFODNN7EXAMPLE");
    }

    #[test]
    fn a_block_anywhere_in_json_leaves_the_body_unchanged() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            builtin_actions: HashMap::from([("private-key".into(), Action::Block)]),
            ..RedactSection::default()
        });
        let body = br#"{"a":"key AKIAIOSFODNN7EXAMPLE","b":"-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----"}"#;
        let (out, hits) = engine.redact_bytes(body).unwrap();
        assert_eq!(out, body);
        assert!(hits.iter().all(|hit| hit.action == Action::Block));
        assert!(hits
            .iter()
            .any(|hit| hit.rule.as_deref() == Some("private-key")));
        let rendered = String::from_utf8_lossy(&out);
        assert!(rendered.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!rendered.contains("@@sv:"));
    }

    #[test]
    fn json_without_a_block_action_redacts_the_value() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        });
        let body = br#"{"note":"key AKIAIOSFODNN7EXAMPLE","content":"plain words"}"#;
        let (out, hits) = engine.redact_bytes(body).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("AKIA"), "{text}");
        assert!(text.contains("plain words"), "{text}");
        assert!(hits.iter().all(|hit| hit.action == Action::Redact));
        let (restored, _) = engine.restore_bytes(text.as_bytes(), false);
        assert_eq!(restored, body);
    }

    #[test]
    fn observe_treats_a_json_block_entry_as_warn() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            mode: Mode::Observe,
            builtin_actions: HashMap::from([("aws-access-key-id".into(), Action::Block)]),
            ..RedactSection::default()
        });
        let body = br#"{"note":"key AKIAIOSFODNN7EXAMPLE"}"#;
        let (out, hits) = engine.redact_bytes(body).unwrap();
        assert_eq!(out, body);
        assert!(hits.iter().all(|hit| hit.action == Action::Warn));
        assert!(hits
            .iter()
            .any(|hit| hit.rule.as_deref() == Some("aws-access-key-id")));
    }

    fn b64(bytes: &[u8]) -> String {
        Base64::encode(&STANDARD, bytes)
    }

    fn plain_engine() -> Engine {
        engine(RedactSection {
            internal_domains: Vec::new(),
            ..RedactSection::default()
        })
    }

    #[test]
    fn block_mode_replaces_binary_blocks_and_keeps_the_rest() {
        let mut engine = plain_engine();
        let png = b"\x89PNG\r\nAKIASVCNCANARYKEY001";
        let pdf = b"%PDF-1.4 pdf.author@exempla.test";
        let image = serde_json::json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": b64(png)}
        });
        let body = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "key AKIAIOSFODNN7EXAMPLE and describe the image"},
                    image,
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": b64(pdf)}},
                    {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", b64(png))}},
                    {"type": "file", "file": {"filename": "notes.pdf", "file_data": format!("data:application/pdf;base64,{}", b64(pdf))}},
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_png",
                        "content": [
                            image,
                            {"type": "text", "text": "nested note AKIAIOSFODNN7EXAMPLE"}
                        ]
                    }
                ]
            }],
            "input": [{
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "keep me"},
                    {"type": "input_image", "image_url": format!("data:image/png;base64,{}", b64(png))},
                    {"type": "input_file", "filename": "notes.pdf", "file_data": format!("data:application/pdf;base64,{}", b64(pdf))}
                ]
            }]
        });
        let raw = serde_json::to_vec(&body).unwrap();
        let (out, hits) = engine.redact_bytes(&raw).unwrap();
        let notes = engine.take_binary_notes();
        assert_eq!(notes.len(), 7, "{notes:?}");
        assert!(notes
            .iter()
            .any(|note| note.kind == "image" && note.bytes == png.len()));
        assert!(notes
            .iter()
            .any(|note| note.kind == "document" && note.bytes == pdf.len()));
        assert!(notes
            .iter()
            .any(|note| note.kind == "file" && note.bytes == pdf.len()));
        let value: Value = serde_json::from_slice(&out).unwrap();
        let content = &value["messages"][0]["content"];
        let text = content[0]["text"].as_str().unwrap();
        assert!(text.contains("describe the image"), "{text}");
        assert!(!text.contains("AKIA"), "{text}");
        assert_eq!(
            content[1]["text"],
            format!("[symveil: image withheld, {} bytes]", png.len())
        );
        assert_eq!(content[1]["type"], "text");
        assert_eq!(
            content[2]["text"],
            format!("[symveil: document withheld, {} bytes]", pdf.len())
        );
        assert_eq!(content[3]["type"], "text");
        assert!(content[3]["text"]
            .as_str()
            .unwrap()
            .starts_with("[symveil: image withheld,"));
        assert_eq!(content[4]["type"], "text");
        assert!(content[4]["text"]
            .as_str()
            .unwrap()
            .starts_with("[symveil: file withheld,"));
        assert_eq!(content[5]["type"], "tool_result");
        assert_eq!(content[5]["tool_use_id"], "toolu_png");
        assert_eq!(
            content[5]["content"][0]["text"],
            format!("[symveil: image withheld, {} bytes]", png.len())
        );
        let nested = content[5]["content"][1]["text"].as_str().unwrap();
        assert!(nested.starts_with("nested note "), "{nested}");
        assert!(!nested.contains("AKIA"), "{nested}");
        let input = &value["input"][0]["content"];
        assert_eq!(input[0]["text"], "keep me");
        assert_eq!(input[1]["type"], "input_text");
        assert_eq!(input[2]["type"], "input_text");
        assert!(input[2]["text"]
            .as_str()
            .unwrap()
            .starts_with("[symveil: file withheld,"));
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains("AKIASVCNCANARYKEY001"), "{rendered}");
        assert!(!rendered.contains("pdf.author@exempla.test"), "{rendered}");
        assert!(!rendered.contains(&b64(png)), "{rendered}");
        assert!(hits
            .iter()
            .any(|hit| hit.original == "AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(value["messages"][0]["role"], "user");
    }

    #[test]
    fn pass_mode_leaves_binary_blocks_and_still_redacts_text() {
        let mut engine = plain_engine();
        engine.set_binary_mode(BinaryMode::Pass);
        let png = b"\x89PNG\r\nAKIASVCNCANARYKEY001";
        let data = b64(png);
        let clean = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe the image"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}}
                ]
            }]
        });
        let raw = serde_json::to_vec(&clean).unwrap();
        let (out, hits) = engine.redact_bytes(&raw).unwrap();
        assert!(hits.is_empty());
        assert!(engine.take_binary_notes().is_empty());
        assert_eq!(out, raw);

        let mixed = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "key AKIAIOSFODNN7EXAMPLE"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}}
                ]
            }]
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&mixed).unwrap())
            .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert!(!value["messages"][0]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("AKIA"));
        assert_eq!(value["messages"][0]["content"][1]["source"]["data"], data);
        assert!(engine.take_binary_notes().is_empty());
    }

    #[test]
    fn remote_https_image_urls_pass_and_data_urls_are_withheld() {
        let mut engine = engine(RedactSection {
            internal_domains: vec!["internal".into()],
            ..RedactSection::default()
        });
        let body = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": "https://cdn.example.test/a.png"}},
                    {"type": "image", "source": {"type": "url", "url": "https://wiki.exempla.internal/a.png"}},
                    {"type": "image_url", "image_url": {"url": "http://cdn.example.test/b.png"}},
                    {"type": "document", "source": {"type": "url", "url": "https://cdn.example.test/a.pdf"}}
                ]
            }]
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let notes = engine.take_binary_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].kind, "document");
        let value: Value = serde_json::from_slice(&out).unwrap();
        let content = &value["messages"][0]["content"];
        assert_eq!(content[0]["type"], "image");
        assert_eq!(
            content[0]["source"]["url"],
            "https://cdn.example.test/a.png"
        );
        let internal = content[1]["source"]["url"].as_str().unwrap();
        assert!(!internal.contains("wiki.exempla.internal"), "{internal}");
        assert!(internal.contains("@@sv:"), "{internal}");
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[2]["type"], "image_url");
        assert_eq!(
            content[2]["image_url"]["url"],
            "http://cdn.example.test/b.png"
        );
        assert_eq!(content[3]["type"], "text");
        assert!(content[3]["text"]
            .as_str()
            .unwrap()
            .starts_with("[symveil: document withheld,"));
    }

    #[test]
    fn scan_withholds_on_a_hit_or_a_decode_error_and_passes_a_clean_payload() {
        let mut engine = engine(RedactSection {
            internal_domains: Vec::new(),
            names: NamesSection {
                terms: vec!["Exempla".into()],
                ..NamesSection::default()
            },
            ..RedactSection::default()
        });
        engine.set_binary_mode(BinaryMode::Scan);
        let dirty = serde_json::json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": b64(b"hello Exempla")}
        });
        let clean = serde_json::json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": b64(b"hello")}
        });
        let broken = serde_json::json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "****"}
        });
        let body = serde_json::json!({"content": [dirty, clean, broken]});
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let notes = engine.take_binary_notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["content"][0]["type"], "text");
        assert_eq!(value["content"][1]["type"], "image");
        assert_eq!(value["content"][1]["source"]["data"], b64(b"hello"));
        assert_eq!(value["content"][2]["type"], "text");
        assert_eq!(
            value["content"][2]["text"],
            "[symveil: image withheld, 4 bytes]"
        );
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains("Exempla"), "{rendered}");
    }

    #[test]
    fn scan_reads_utf16le_and_learned_vault_terms() {
        let mut vault = Vault::ephemeral();
        vault
            .assign("svcn-learned-term-0001", Category::Identifier, None)
            .unwrap();
        let mut engine = Engine::new(
            vault,
            &RedactSection {
                internal_domains: Vec::new(),
                names: NamesSection {
                    terms: vec!["Exempla".into()],
                    ..NamesSection::default()
                },
                ..RedactSection::default()
            },
        )
        .unwrap();
        engine.set_binary_mode(BinaryMode::Scan);
        let mut utf16 = Vec::new();
        for unit in "Exempla".encode_utf16() {
            utf16.extend(unit.to_le_bytes());
        }
        assert!(!String::from_utf8_lossy(&utf16).contains("Exempla"));
        let learned = b"prefix svcn-learned-term-0001 suffix";
        let body = serde_json::json!({
            "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "application/octet-stream", "data": b64(&utf16)}},
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": b64(learned)}}
            ]
        });
        let (out, _) = engine
            .redact_bytes(&serde_json::to_vec(&body).unwrap())
            .unwrap();
        let notes = engine.take_binary_notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert_eq!(notes[0].kind, "image");
        assert_eq!(notes[0].bytes, utf16.len());
        assert_eq!(notes[1].kind, "document");
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains("svcn-learned-term-0001"), "{rendered}");
        assert!(!rendered.contains("Exempla"), "{rendered}");
    }

    fn widget_rule(action: Option<Action>) -> RedactSection {
        RedactSection {
            internal_domains: Vec::new(),
            secrets: vec![SecretRule {
                name: "widget-token".into(),
                regex: r"\bwidget_tok_[A-Za-z0-9]{8}\b".into(),
                action,
            }],
            ..RedactSection::default()
        }
    }
}
