//! Gemini request walk.
//!
//! `generateContent`, `streamGenerateContent`, and `countTokens` redact known
//! free-text fields. Thought text is redacted unless a signature field is
//! present. `thoughtSignature` itself is copied unchanged and is not scanned;
//! the text beside it refuses on a secret or a learned symbol. A key this walk
//! does not name refuses the request. The body is not forwarded.
//!
//! Code Assist bootstrap (`loadCodeAssist`, `onboardUser`) has no free-text
//! field. Every string is an identifier: a configured term refuses the call.

use anyhow::{bail, Result};
use serde_json::{Map, Value};

use crate::config::Action;
use crate::provider::gemini_method;
use crate::redact::{Engine, Hit};

pub fn redact_request(engine: &mut Engine, body: &[u8], path: &str) -> Result<(Vec<u8>, Vec<Hit>)> {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok((body.to_vec(), Vec::new()));
    }
    let mut value: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => bail!("refused: Gemini request is not JSON"),
    };
    let mut hits = Vec::new();
    let method = gemini_method(path);
    let blocked = match method {
        Some("generateContent") | Some("streamGenerateContent") | Some("countTokens") => {
            walk_generate(engine, &mut value, &mut hits, "request")?
        }
        Some("loadCodeAssist") | Some("onboardUser") => {
            walk_bootstrap(engine, &mut value, &mut hits, "request")?
        }
        Some(method) => bail!("refused: unrecognised Gemini method {method}"),
        None => bail!("refused: unrecognised Gemini path"),
    };
    if blocked || hits.iter().any(|hit| hit.action == Action::Block) {
        return Ok((body.to_vec(), hits));
    }
    let out = serde_json::to_vec(&value)?;
    Ok((out, hits))
}

fn walk_generate(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let wrapped = map.contains_key("request") && !map.contains_key("contents");
    if wrapped {
        walk_wrapper(engine, map, hits, path)
    } else {
        walk_generate_body(engine, map, hits, path)
    }
}

fn walk_wrapper(
    engine: &mut Engine,
    map: &mut Map<String, Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "model" | "project" | "user_prompt_id" | "userPromptId" | "requestId"
            | "request_id" | "session_id" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
            }
            "enabled_credit_types" => {
                if seal_string_list(engine, map.get_mut(&key), &child_path)? {
                    return Ok(true);
                }
            }
            "request" => {
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                let body = expect_object(child, &child_path)?;
                if walk_generate_body(engine, body, hits, &child_path)? {
                    return Ok(true);
                }
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(false)
}

fn walk_generate_body(
    engine: &mut Engine,
    map: &mut Map<String, Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "contents" => walk_contents(engine, map.get_mut(&key), hits, &child_path)?,
            "systemInstruction" | "system_instruction" => {
                walk_system(engine, map.get_mut(&key), hits, &child_path)?
            }
            "tools" => walk_tools(engine, map.get_mut(&key), hits, &child_path)?,
            "toolConfig" | "tool_config" => {
                walk_tool_config(engine, map.get_mut(&key), &child_path)?
            }
            "generationConfig" | "generation_config" => {
                walk_generation_config(engine, map.get_mut(&key), hits, &child_path)?
            }
            "safetySettings" | "safety_settings" => {
                walk_safety(engine, map.get_mut(&key), &child_path)?
            }
            "cachedContent" | "cached_content" | "model" | "session_id" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "labels" => walk_labels(engine, map.get_mut(&key), hits, &child_path)?,
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_contents(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        if walk_content(engine, item, hits, &join(path, &index.to_string()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_system(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    match value {
        Value::String(text) => redact_owned(engine, text, hits),
        Value::Object(_) => walk_content(engine, value, hits, path),
        _ => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn walk_content(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "role" => seal_string_value(engine, map.get(&key), &child_path)?,
            "parts" => {
                if walk_parts(engine, map.get_mut(&key), hits, &child_path)? {
                    return Ok(true);
                }
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(false)
}

fn walk_parts(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        if walk_part(engine, item, hits, &join(path, &index.to_string()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_part(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let signed = map.contains_key("thoughtSignature") || map.contains_key("thought_signature");
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "text" => match map.get_mut(&key) {
                Some(Value::String(text)) if signed => {
                    seal_immutable(engine, text, &child_path)?;
                    false
                }
                Some(Value::String(text)) => redact_owned(engine, text, hits)?,
                Some(_) => bail!("refused: unrecognised Gemini field {child_path}"),
                None => false,
            },
            "thought" => {
                if map.get(&key).is_some_and(|value| !value.is_boolean()) {
                    bail!("refused: unrecognised Gemini field {child_path}");
                }
                false
            }
            "thoughtSignature" | "thought_signature" => {
                if map.get(&key).is_some_and(|value| !value.is_string()) {
                    bail!("refused: unrecognised Gemini field {child_path}");
                }
                false
            }
            "functionCall" | "function_call" => {
                walk_function_call(engine, map.get_mut(&key), hits, &child_path)?
            }
            "functionResponse" | "function_response" => {
                walk_function_response(engine, map.get_mut(&key), hits, &child_path)?
            }
            "executableCode" | "executable_code" => {
                walk_executable_code(engine, map.get_mut(&key), hits, &child_path)?
            }
            "codeExecutionResult" | "code_execution_result" => {
                walk_code_result(engine, map.get_mut(&key), hits, &child_path)?
            }
            "inlineData" | "inline_data" | "fileData" | "file_data" => {
                bail!("refused: unrecognised Gemini field {child_path}")
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_function_call(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "name" | "id" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "args" | "partialArgs" => redact_json_text(engine, map.get_mut(&key), hits)?,
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_function_response(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "name" | "id" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "response" => redact_json_text(engine, map.get_mut(&key), hits)?,
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_executable_code(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "language" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "code" => match map.get_mut(&key) {
                Some(Value::String(text)) => redact_owned(engine, text, hits)?,
                Some(_) => bail!("refused: unrecognised Gemini field {child_path}"),
                None => false,
            },
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_code_result(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "outcome" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "output" => match map.get_mut(&key) {
                Some(Value::String(text)) => redact_owned(engine, text, hits)?,
                Some(_) => bail!("refused: unrecognised Gemini field {child_path}"),
                None => false,
            },
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_tools(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        if walk_tool(engine, item, hits, &join(path, &index.to_string()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_tool(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "functionDeclarations" | "function_declarations" => {
                walk_declarations(engine, map.get_mut(&key), hits, &child_path)?
            }
            "googleSearch"
            | "google_search"
            | "codeExecution"
            | "code_execution"
            | "googleSearchRetrieval"
            | "urlContext"
            | "url_context" => {
                refuse_nested_strings(map.get(&key), &child_path)?;
                false
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_declarations(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        if walk_declaration(engine, item, hits, &join(path, &index.to_string()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_declaration(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "name" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "description" => match map.get_mut(&key) {
                Some(Value::String(text)) => redact_owned(engine, text, hits)?,
                Some(_) => bail!("refused: unrecognised Gemini field {child_path}"),
                None => false,
            },
            "parameters"
            | "parametersJsonSchema"
            | "parameters_json_schema"
            | "response"
            | "responseJsonSchema" => walk_schema(engine, map.get_mut(&key), hits, &child_path)?,
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_schema(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let child_path = join(path, &key);
                let blocked = match key.as_str() {
                    "description" | "title" | "pattern" => match map.get_mut(&key) {
                        Some(Value::String(text)) => redact_owned(engine, text, hits)?,
                        Some(_) => bail!("refused: unrecognised Gemini field {child_path}"),
                        None => false,
                    },
                    "type" | "format" => {
                        seal_string_value(engine, map.get(&key), &child_path)?;
                        false
                    }
                    "nullable" => {
                        expect_bool(map.get(&key), &child_path)?;
                        false
                    }
                    "enum" => redact_json_text(engine, map.get_mut(&key), hits)?,
                    "properties" => {
                        walk_property_map(engine, map.get_mut(&key), hits, &child_path)?
                    }
                    "required" | "propertyOrdering" => {
                        seal_string_list(engine, map.get_mut(&key), &child_path)?
                    }
                    "items" | "additionalProperties" => {
                        if map.get(&key).is_some_and(Value::is_boolean) {
                            false
                        } else {
                            walk_schema(engine, map.get_mut(&key), hits, &child_path)?
                        }
                    }
                    "anyOf" | "oneOf" | "allOf" => {
                        walk_schema_list(engine, map.get_mut(&key), hits, &child_path)?
                    }
                    "minimum" | "maximum" | "minItems" | "maxItems" | "minLength" | "maxLength" => {
                        seal_number(engine, map.get(&key), &child_path)?;
                        false
                    }
                    "example" | "default" => redact_json_text(engine, map.get_mut(&key), hits)?,
                    _ => bail!("refused: unrecognised Gemini field {child_path}"),
                };
                if blocked {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Bool(_) => Ok(false),
        _ => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn walk_property_map(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        refuse_key(engine, &key, path)?;
        if walk_schema(engine, map.get_mut(&key), hits, &join(path, &key))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_schema_list(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        if walk_schema(engine, Some(item), hits, &join(path, &index.to_string()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_tool_config(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "functionCallingConfig" | "function_calling_config" => {
                walk_calling_config(engine, map.get_mut(&key), &child_path)?;
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(false)
}

fn walk_calling_config(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "mode" => seal_string_value(engine, map.get(&key), &child_path)?,
            "allowedFunctionNames" | "allowed_function_names" => {
                seal_string_list(engine, map.get_mut(&key), &child_path)?;
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(())
}

fn walk_generation_config(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        let blocked = match key.as_str() {
            "temperature" | "topP" | "top_p" | "topK" | "top_k" | "candidateCount"
            | "candidate_count" | "maxOutputTokens" | "max_output_tokens" | "seed"
            | "presencePenalty" | "presence_penalty" | "frequencyPenalty" | "frequency_penalty"
            | "responseLogprobs" | "response_logprobs" | "logprobs" => {
                seal_number(engine, map.get(&key), &child_path)?;
                false
            }
            "stopSequences" | "stop_sequences" => {
                redact_json_text(engine, map.get_mut(&key), hits)?
            }
            "responseMimeType" | "response_mime_type" | "mediaResolution" | "media_resolution" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
                false
            }
            "responseSchema" | "response_schema" | "responseJsonSchema" => {
                walk_schema(engine, map.get_mut(&key), hits, &child_path)?
            }
            "thinkingConfig" | "thinking_config" => {
                walk_thinking_config(engine, map.get_mut(&key), &child_path)?;
                false
            }
            "responseModalities" | "response_modalities" => {
                seal_string_list(engine, map.get_mut(&key), &child_path)?
            }
            "audioTimestamp" | "audio_timestamp" => {
                expect_bool(map.get(&key), &child_path)?;
                false
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        };
        if blocked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn walk_thinking_config(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "thinkingBudget" | "thinking_budget" => {
                seal_number(engine, map.get(&key), &child_path)?;
            }
            "includeThoughts" | "include_thoughts" => {
                expect_bool(map.get(&key), &child_path)?;
            }
            "thinkingLevel" | "thinking_level" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(())
}

fn walk_safety(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter_mut().enumerate() {
        let child_path = join(path, &index.to_string());
        let map = expect_object(item, &child_path)?;
        let keys: Vec<String> = map.keys().cloned().collect();
        for key in keys {
            let field = join(&child_path, &key);
            match key.as_str() {
                "category" | "threshold" | "method" => {
                    seal_string_value(engine, map.get(&key), &field)?;
                }
                _ => bail!("refused: unrecognised Gemini field {field}"),
            }
        }
    }
    Ok(false)
}

fn walk_labels(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        refuse_key(engine, &key, path)?;
        match map.get_mut(&key) {
            Some(Value::String(text)) => {
                if redact_owned(engine, text, hits)? {
                    return Ok(true);
                }
            }
            _ => bail!("refused: unrecognised Gemini field {}", join(path, &key)),
        }
    }
    Ok(false)
}

fn walk_bootstrap(
    engine: &mut Engine,
    value: &mut Value,
    _hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "cloudaicompanionProject" | "tierId" | "tier_id" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
            }
            "metadata" => walk_metadata(engine, map.get_mut(&key), &child_path)?,
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(false)
}

fn walk_metadata(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let map = expect_object(value, path)?;
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let child_path = join(path, &key);
        match key.as_str() {
            "ideType" | "ideVersion" | "pluginVersion" | "platform" | "updateChannel"
            | "duetProject" | "pluginType" => {
                seal_string_value(engine, map.get(&key), &child_path)?;
            }
            _ => bail!("refused: unrecognised Gemini field {child_path}"),
        }
    }
    Ok(())
}

/// Tool arguments and function responses are free-form JSON. Every string is
/// redacted. Keys are identifiers and refuse when they hold a configured term.
fn redact_json_text(
    engine: &mut Engine,
    value: Option<&mut Value>,
    hits: &mut Vec<Hit>,
) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    redact_value(engine, value, hits, "request")
}

fn redact_value(
    engine: &mut Engine,
    value: &mut Value,
    hits: &mut Vec<Hit>,
    path: &str,
) -> Result<bool> {
    match value {
        Value::String(text) => redact_owned(engine, text, hits),
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                if redact_value(engine, item, hits, &join(path, &index.to_string()))? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                refuse_key(engine, &key, path)?;
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                if redact_value(engine, child, hits, &join(path, &key))? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Number(number) => {
            seal_text(engine, &number.to_string(), path)?;
            Ok(false)
        }
        Value::Bool(_) | Value::Null => Ok(false),
    }
}

fn refuse_nested_strings(value: Option<&Value>, path: &str) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    if contains_string(value) {
        bail!("refused: unrecognised Gemini field {path}");
    }
    Ok(())
}

fn contains_string(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Array(items) => items.iter().any(contains_string),
        Value::Object(map) => map.values().any(contains_string),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn redact_owned(engine: &mut Engine, text: &mut String, hits: &mut Vec<Hit>) -> Result<bool> {
    let (next, found) = engine.redact_str(text)?;
    let blocked = found.iter().any(|hit| hit.action == Action::Block);
    hits.extend(found);
    *text = next;
    Ok(blocked)
}

fn seal_string_value(engine: &mut Engine, value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        None => Ok(()),
        Some(Value::String(text)) => seal_text(engine, text, path),
        Some(_) => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn seal_string_list(engine: &mut Engine, value: Option<&mut Value>, path: &str) -> Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    let items = expect_array(value, path)?;
    for (index, item) in items.iter().enumerate() {
        match item {
            Value::String(text) => seal_text(engine, text, &join(path, &index.to_string()))?,
            _ => bail!(
                "refused: unrecognised Gemini field {}",
                join(path, &index.to_string())
            ),
        }
    }
    Ok(false)
}

fn seal_number(engine: &mut Engine, value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        None => Ok(()),
        Some(Value::Number(number)) => seal_text(engine, &number.to_string(), path),
        Some(_) => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn seal_text(engine: &mut Engine, text: &str, path: &str) -> Result<()> {
    if let Some(kind) = engine.configured_term_kind(text) {
        bail!("{}", field_refusal(path, &kind));
    }
    Ok(())
}

fn seal_immutable(engine: &mut Engine, text: &str, path: &str) -> Result<()> {
    if let Some(kind) = engine.immutable_secret_kind(text) {
        bail!("{}", field_refusal(path, &kind));
    }
    Ok(())
}

/// Object keys are identifier slots. A builtin secret that is the whole key
/// refuses. The key text is not copied into the error.
fn refuse_key(engine: &mut Engine, key: &str, parent: &str) -> Result<()> {
    if let Some(kind) = engine.configured_term_kind(key) {
        bail!("{}", field_refusal(&format!("{parent}.key"), &kind));
    }
    Ok(())
}

fn field_refusal(path: &str, kind: &str) -> String {
    let line = format!(
        "refused: 1 non-text field(s) contain a configured term ({path}: not a thinking field; {kind})"
    );
    tracing::warn!(refusal = %line, "configured term refused");
    line
}

fn expect_bool(value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        Some(Value::Bool(_)) => Ok(()),
        _ => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn expect_object<'a>(value: &'a mut Value, path: &str) -> Result<&'a mut Map<String, Value>> {
    match value {
        Value::Object(map) => Ok(map),
        _ => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn expect_array<'a>(value: &'a mut Value, path: &str) -> Result<&'a mut Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        _ => bail!("refused: unrecognised Gemini field {path}"),
    }
}

fn join(parent: &str, piece: &str) -> String {
    if parent.is_empty() {
        piece.to_string()
    } else {
        format!("{parent}.{piece}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RedactSection;
    use crate::redact::Engine;
    use crate::vault::Vault;

    const AWS: &str = "AKIAIOSFODNN7EXAMPLE";

    fn engine() -> Engine {
        Engine::new(
            Vault::ephemeral(),
            &RedactSection {
                internal_domains: Vec::new(),
                ..RedactSection::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn thought_text_without_a_signature_is_redacted() {
        let mut engine = engine();
        let body = serde_json::json!({
            "contents": [{
                "role": "user",
                "parts": [{"thought": true, "text": format!("key {AWS}")}]
            }]
        });
        let (out, _) = redact_request(
            &mut engine,
            &serde_json::to_vec(&body).unwrap(),
            "/v1beta/models/gemini-test:generateContent",
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(AWS), "{text}");
    }

    #[test]
    fn a_secret_used_as_a_function_response_key_is_refused() {
        let mut engine = engine();
        let body = serde_json::json!({
            "contents": [{
                "role": "user",
                "parts": [{
                    "functionResponse": {
                        "name": "read_file",
                        "response": { AWS: "value" }
                    }
                }]
            }]
        });
        let err = redact_request(
            &mut engine,
            &serde_json::to_vec(&body).unwrap(),
            "/v1beta/models/gemini-test:generateContent",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("refused"), "{err}");
        assert!(!err.contains(AWS), "{err}");
    }
}
