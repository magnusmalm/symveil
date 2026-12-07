//! Harness registry.
//!
//! Each provider names its upstream hosts, how auth headers are copied, which
//! JSON fields hold free text, how a stream is framed, and which fields must
//! be copied byte-identical. Adding a provider is a new [`Provider`] variant
//! plus the match arms the compiler then requires. Anthropic and OpenAI
//! (including Grok on `/v1/responses`) still run [`crate::redact::Engine::redact_bytes`].
//! Gemini uses its own fail-closed walk.

use anyhow::Result;

use crate::gemini;
use crate::proxy::{self, Route};
use crate::redact::{Engine, Hit};

/// Where a request is sent. Bases have no API-version suffix.
pub struct UpstreamBases<'a> {
    pub openai: &'a str,
    pub anthropic: &'a str,
    pub gemini: &'a str,
    pub gemini_code_assist: &'a str,
}

/// Auth headers are copied as opaque bytes and are not logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPassthrough {
    /// `Authorization`, `Cookie`, `x-api-key`, `x-goog-api-key`, `x-grok-*`,
    /// `anthropic-beta`, and `anthropic-version`. The query string, including
    /// a Gemini `key` parameter, is forwarded with the path and is not logged.
    OpaqueHeaders,
}

/// How the upstream frames a streamed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFormat {
    /// SSE when the response is `text/event-stream`, or when the request body
    /// sets `stream: true` and the response is not JSON.
    EventStream,
    /// `streamGenerateContent`: SSE (`alt=sse` / `text/event-stream`) or a
    /// JSON array of `GenerateContentResponse` values.
    GeminiSseAndJson,
}

/// One upstream API family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
    Gemini,
}

impl Provider {
    pub fn id(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
        }
    }

    /// Default hosts. The configured base replaces the origin; the path the
    /// client sends is appended unchanged.
    pub fn hosts(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &["api.anthropic.com"],
            Self::OpenAi => &["api.openai.com", "api.x.ai", "cli-chat-proxy.grok.com"],
            Self::Gemini => &[
                "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com",
            ],
        }
    }

    pub fn auth(self) -> AuthPassthrough {
        match self {
            Self::Anthropic | Self::OpenAi | Self::Gemini => AuthPassthrough::OpaqueHeaders,
        }
    }

    pub fn stream_format(self) -> StreamFormat {
        match self {
            Self::Anthropic | Self::OpenAi => StreamFormat::EventStream,
            Self::Gemini => StreamFormat::GeminiSseAndJson,
        }
    }

    /// Free-text locations this provider redacts on the way out and restores
    /// on the way back. Signature fields are not in this list.
    pub fn free_text_fields(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &[
                "messages[].content",
                "system",
                "tools[].description",
                "tools[].input_schema",
                "tool_result.content",
                "tool_use.input",
            ],
            Self::OpenAi => &[
                "messages[].content",
                "input",
                "tools[].description",
                "tools[].parameters",
                "function.arguments",
                "function_call_output.output",
            ],
            Self::Gemini => &[
                "contents[].parts[].text",
                "systemInstruction.parts[].text",
                "tools[].functionDeclarations[].description",
                "functionCall.args",
                "functionResponse.response",
                "executableCode.code",
                "codeExecutionResult.output",
                "generationConfig.stopSequences",
            ],
        }
    }

    /// Copied byte-identical. A configured term inside one of these refuses
    /// the request for Anthropic and OpenAI only when it is not a
    /// provider-issued blob. Gemini `thoughtSignature` is not scanned.
    pub fn untouched_fields(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &[
                "thinking",
                "thinking.signature",
                "redacted_thinking.data",
                "compaction",
            ],
            Self::OpenAi => &[
                "reasoning.encrypted_content",
                "reasoning_content",
                "reasoning.summary",
            ],
            Self::Gemini => &["thoughtSignature", "thought_signature"],
        }
    }

    /// `streamGenerateContent` is a stream even when the JSON body has no
    /// `stream` flag. Other providers leave that decision to the body flag.
    pub fn expects_stream(self, path: &str) -> bool {
        match self {
            Self::Anthropic | Self::OpenAi => false,
            Self::Gemini => gemini_method(path) == Some("streamGenerateContent"),
        }
    }

    pub fn upstream<'a>(self, path: &str, bases: &UpstreamBases<'a>) -> &'a str {
        match self {
            Self::Anthropic => bases.anthropic,
            Self::OpenAi => bases.openai,
            Self::Gemini => {
                if path.starts_with("/v1internal") {
                    bases.gemini_code_assist
                } else {
                    bases.gemini
                }
            }
        }
    }

    pub fn redact(
        self,
        engine: &mut Engine,
        body: &[u8],
        path: &str,
    ) -> Result<(Vec<u8>, Vec<Hit>)> {
        match self {
            Self::Anthropic | Self::OpenAi => engine.redact_bytes(body),
            Self::Gemini => gemini::redact_request(engine, body, path),
        }
    }

    /// Host-specific body rewrite after redaction. Only the OpenAI provider
    /// changes bytes, and only for `api.x.ai` `POST /v1/responses`.
    pub fn rewrite(self, base: &str, path: &str, body: Vec<u8>) -> Vec<u8> {
        match self {
            Self::Anthropic | Self::Gemini => body,
            Self::OpenAi => proxy::forward_body(base, path, body),
        }
    }

    pub fn route(self) -> Route {
        match self {
            Self::Anthropic => Route::Anthropic,
            Self::OpenAi => Route::OpenAi,
            Self::Gemini => Route::Gemini,
        }
    }
}

/// First match wins. Anthropic's `/v1/messages` prefix is before OpenAI's
/// `/v1` prefix. Gemini is before OpenAI so `/v1/models/{model}:generateContent`
/// is not treated as a chat completion.
pub fn resolve(path: &str) -> Option<Provider> {
    if path == "/v1/messages" || path.starts_with("/v1/messages/") {
        return Some(Provider::Anthropic);
    }
    if is_gemini_path(path) {
        return Some(Provider::Gemini);
    }
    if path == "/v1" || path.starts_with("/v1/") {
        return Some(Provider::OpenAi);
    }
    None
}

pub fn classify(path: &str) -> Route {
    if path == "/health" {
        return Route::Health;
    }
    match resolve(path) {
        Some(provider) => provider.route(),
        None => Route::Unknown,
    }
}

pub fn is_gemini_path(path: &str) -> bool {
    if path == "/v1beta" || path.starts_with("/v1beta/") {
        return true;
    }
    if path == "/v1internal" || path.starts_with("/v1internal/") || path.starts_with("/v1internal:")
    {
        return true;
    }
    matches!(
        path.rsplit_once(':'),
        Some((head, method)) if !method.is_empty() && head.contains("/models/")
    )
}

pub fn gemini_method(path: &str) -> Option<&str> {
    let (_, method) = path.rsplit_once(':')?;
    if method.is_empty() {
        None
    } else {
        Some(method)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_keeps_existing_routes_and_claims_gemini() {
        assert_eq!(classify("/health"), Route::Health);
        assert_eq!(classify("/v1/messages"), Route::Anthropic);
        assert_eq!(classify("/v1/messages/count_tokens"), Route::Anthropic);
        assert_eq!(classify("/v1/chat/completions"), Route::OpenAi);
        assert_eq!(classify("/v1/responses"), Route::OpenAi);
        assert_eq!(classify("/v1/models"), Route::OpenAi);
        assert_eq!(classify("/"), Route::Unknown);
        assert_eq!(
            classify("/v1beta/models/gemini-test:generateContent"),
            Route::Gemini
        );
        assert_eq!(
            classify("/v1beta/models/gemini-test:streamGenerateContent"),
            Route::Gemini
        );
        assert_eq!(
            classify("/v1/models/gemini-test:generateContent"),
            Route::Gemini
        );
        assert_eq!(classify("/v1internal:streamGenerateContent"), Route::Gemini);
        assert_eq!(classify("/v1internal:loadCodeAssist"), Route::Gemini);
        assert!(Provider::Gemini.expects_stream("/v1beta/models/gemini-test:streamGenerateContent"));
        assert!(!Provider::Gemini.expects_stream("/v1beta/models/gemini-test:generateContent"));
        assert!(!Provider::Anthropic.expects_stream("/v1/messages"));
        let bases = UpstreamBases {
            openai: "https://api.openai.com",
            anthropic: "https://api.anthropic.com",
            gemini: "https://generativelanguage.googleapis.com",
            gemini_code_assist: "https://cloudcode-pa.googleapis.com",
        };
        assert_eq!(
            Provider::Gemini.upstream("/v1internal:generateContent", &bases),
            bases.gemini_code_assist
        );
        assert_eq!(
            Provider::Gemini.upstream("/v1beta/models/m:generateContent", &bases),
            bases.gemini
        );
        assert!(Provider::Gemini
            .untouched_fields()
            .contains(&"thoughtSignature"));
        assert_eq!(Provider::OpenAi.auth(), AuthPassthrough::OpaqueHeaders);
    }
}
