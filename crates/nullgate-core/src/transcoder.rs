use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    #[serde(alias = "openai-compatible", alias = "openai_compatible")]
    OpenAi,
    #[serde(alias = "claude")]
    Anthropic,
    #[serde(alias = "google")]
    Gemini,
    Ollama,
}

impl UpstreamProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
        }
    }

    #[must_use]
    pub fn infer(upstream_name: &str, base_url: &str, model: Option<&str>) -> Self {
        let name_l = upstream_name.to_ascii_lowercase();
        let url_l = base_url.to_ascii_lowercase();
        let model_l = model.unwrap_or_default().to_ascii_lowercase();

        if url_l.contains("anthropic.com")
            || name_l.contains("anthropic")
            || name_l.contains("claude")
            || model_l.starts_with("claude")
        {
            return Self::Anthropic;
        }
        if url_l.contains("generativelanguage.googleapis.com")
            || name_l.contains("gemini")
            || model_l.starts_with("gemini")
        {
            return Self::Gemini;
        }
        if url_l.contains(":11434")
            || name_l.contains("ollama")
            || model_l.contains("qwen")
            || model_l.contains("llama")
        {
            return Self::Ollama;
        }
        Self::OpenAi
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TranscodedRequest {
    pub protocol: UpstreamProtocol,
    pub path: String,
    pub target_model: String,
    pub stream: bool,
    pub body: Value,
    pub extra_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamTranscodeResult {
    pub text_delta: String,
    pub sse_frames: Vec<String>,
    pub done: bool,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn extract_text_content(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Some(other) if !other.is_null() => other.to_string(),
        _ => String::new(),
    }
}

fn parse_tool_arguments(raw: Option<&Value>) -> Value {
    match raw {
        Some(Value::Object(map)) => Value::Object(map.clone()),
        Some(Value::String(s)) => {
            serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({ "raw": s }))
        }
        Some(other) if !other.is_null() => json!({ "value": other }),
        _ => json!({}),
    }
}

fn resolve_target_model(req: &Value, default_model: Option<&str>) -> String {
    if let Some(m) = default_model.map(str::trim).filter(|s| !s.is_empty()) {
        return m.to_string();
    }
    req.get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

#[must_use]
pub fn format_openai_sse_chunk(
    id: &str,
    model: &str,
    content: Option<&str>,
    finish_reason: Option<&str>,
) -> String {
    let mut delta = Map::new();
    if let Some(text) = content {
        delta.insert("content".to_string(), Value::String(text.to_string()));
    }
    let finish = finish_reason.map_or(Value::Null, |r| Value::String(r.to_string()));
    let payload = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": now_unix_secs(),
        "model": model,
        "choices": [{
            "index": 0,
            "delta": Value::Object(delta),
            "finish_reason": finish,
        }]
    });
    format!("data: {payload}\n\n")
}

pub fn transcode_openai_request(
    protocol: UpstreamProtocol,
    req: &Value,
    default_model: Option<&str>,
) -> Result<TranscodedRequest, String> {
    let messages = req
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| "universal chat request requires a 'messages' array".to_string())?;
    if messages.is_empty() {
        return Err("universal chat request 'messages' array cannot be empty".to_string());
    }

    let target_model = resolve_target_model(req, default_model);
    let stream = req.get("stream").and_then(Value::as_bool).unwrap_or(false);

    match protocol {
        UpstreamProtocol::OpenAi => {
            let mut body = req.clone();
            if let Some(obj) = body.as_object_mut() {
                obj.insert("model".to_string(), Value::String(target_model.clone()));
                obj.insert("stream".to_string(), Value::Bool(stream));
            }
            Ok(TranscodedRequest {
                protocol,
                path: "/v1/chat/completions".to_string(),
                target_model,
                stream,
                body,
                extra_headers: Vec::new(),
            })
        }
        UpstreamProtocol::Anthropic => {
            let mut system_parts = Vec::new();
            let mut out_messages = Vec::new();

            for msg in messages {
                let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
                match role {
                    "system" | "developer" => {
                        let txt = extract_text_content(msg.get("content"));
                        if !txt.is_empty() {
                            system_parts.push(txt);
                        }
                    }
                    "tool" | "function" => {
                        let tool_use_id = msg
                            .get("tool_call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("tool_call_0");
                        let text = extract_text_content(msg.get("content"));
                        out_messages.push(json!({
                            "role": "user",
                            "content": [{
                                "type": "tool_result",
                                "tool_use_id": tool_use_id,
                                "content": text,
                            }]
                        }));
                    }
                    "assistant" => {
                        let mut blocks = Vec::new();
                        let text = extract_text_content(msg.get("content"));
                        if !text.is_empty() {
                            blocks.push(json!({ "type": "text", "text": text }));
                        }
                        if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                            for (idx, tc) in tcs.iter().enumerate() {
                                let id = tc
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .map_or_else(|| format!("toolu_{idx}"), ToOwned::to_owned);
                                let func = tc.get("function").unwrap_or(tc);
                                let name = func
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown_tool");
                                let input = parse_tool_arguments(func.get("arguments"));
                                blocks.push(json!({
                                    "type": "tool_use",
                                    "id": id,
                                    "name": name,
                                    "input": input,
                                }));
                            }
                        }
                        if !blocks.is_empty() {
                            out_messages.push(json!({ "role": "assistant", "content": blocks }));
                        }
                    }
                    _ => {
                        let text = extract_text_content(msg.get("content"));
                        out_messages.push(json!({ "role": "user", "content": text }));
                    }
                }
            }

            let max_tokens = req
                .get("max_tokens")
                .or_else(|| req.get("max_completion_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(1024);

            let mut body = Map::new();
            body.insert("model".to_string(), Value::String(target_model.clone()));
            body.insert("max_tokens".to_string(), json!(max_tokens));
            body.insert("messages".to_string(), Value::Array(out_messages));
            if stream {
                body.insert("stream".to_string(), Value::Bool(true));
            }
            if !system_parts.is_empty() {
                body.insert("system".to_string(), Value::String(system_parts.join("\n")));
            }
            if let Some(temp) = req.get("temperature").and_then(Value::as_f64) {
                body.insert("temperature".to_string(), json!(temp));
            }
            if let Some(tools) = req.get("tools").and_then(Value::as_array) {
                let mut anthropic_tools = Vec::new();
                for tool in tools {
                    let func = tool.get("function").unwrap_or(tool);
                    if let Some(name) = func.get("name").and_then(Value::as_str) {
                        let desc = func
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let schema = func
                            .get("parameters")
                            .cloned()
                            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                        anthropic_tools.push(json!({
                            "name": name,
                            "description": desc,
                            "input_schema": schema,
                        }));
                    }
                }
                if !anthropic_tools.is_empty() {
                    body.insert("tools".to_string(), Value::Array(anthropic_tools));
                }
            }

            Ok(TranscodedRequest {
                protocol,
                path: "/v1/messages".to_string(),
                target_model,
                stream,
                body: Value::Object(body),
                extra_headers: vec![("anthropic-version".to_string(), "2023-06-01".to_string())],
            })
        }
        UpstreamProtocol::Gemini => {
            let mut system_parts = Vec::new();
            let mut contents = Vec::new();

            for msg in messages {
                let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
                match role {
                    "system" | "developer" => {
                        let txt = extract_text_content(msg.get("content"));
                        if !txt.is_empty() {
                            system_parts.push(json!({ "text": txt }));
                        }
                    }
                    "tool" | "function" => {
                        let name = msg
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool_response");
                        let text = extract_text_content(msg.get("content"));
                        contents.push(json!({
                            "role": "function",
                            "parts": [{
                                "functionResponse": {
                                    "name": name,
                                    "response": { "content": text }
                                }
                            }]
                        }));
                    }
                    "assistant" => {
                        let mut parts = Vec::new();
                        let text = extract_text_content(msg.get("content"));
                        if !text.is_empty() {
                            parts.push(json!({ "text": text }));
                        }
                        if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                            for tc in tcs {
                                let func = tc.get("function").unwrap_or(tc);
                                if let Some(name) = func.get("name").and_then(Value::as_str) {
                                    let args = parse_tool_arguments(func.get("arguments"));
                                    parts.push(json!({
                                        "functionCall": {
                                            "name": name,
                                            "args": args,
                                        }
                                    }));
                                }
                            }
                        }
                        if !parts.is_empty() {
                            contents.push(json!({ "role": "model", "parts": parts }));
                        }
                    }
                    _ => {
                        let text = extract_text_content(msg.get("content"));
                        contents.push(json!({
                            "role": "user",
                            "parts": [{ "text": text }]
                        }));
                    }
                }
            }

            let mut body = Map::new();
            body.insert("contents".to_string(), Value::Array(contents));
            if !system_parts.is_empty() {
                body.insert(
                    "systemInstruction".to_string(),
                    json!({ "parts": system_parts }),
                );
            }

            let mut gen_cfg = Map::new();
            if let Some(temp) = req.get("temperature").and_then(Value::as_f64) {
                gen_cfg.insert("temperature".to_string(), json!(temp));
            }
            if let Some(max_tok) = req
                .get("max_tokens")
                .or_else(|| req.get("max_completion_tokens"))
                .and_then(Value::as_u64)
            {
                gen_cfg.insert("maxOutputTokens".to_string(), json!(max_tok));
            }
            if !gen_cfg.is_empty() {
                body.insert("generationConfig".to_string(), Value::Object(gen_cfg));
            }

            if let Some(tools) = req.get("tools").and_then(Value::as_array) {
                let mut decls = Vec::new();
                for tool in tools {
                    let func = tool.get("function").unwrap_or(tool);
                    if let Some(name) = func.get("name").and_then(Value::as_str) {
                        let desc = func
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let params = func
                            .get("parameters")
                            .cloned()
                            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                        decls.push(json!({
                            "name": name,
                            "description": desc,
                            "parameters": params,
                        }));
                    }
                }
                if !decls.is_empty() {
                    body.insert(
                        "tools".to_string(),
                        json!([{ "functionDeclarations": decls }]),
                    );
                }
            }

            let path = if stream {
                format!("/v1beta/models/{target_model}:streamGenerateContent?alt=sse")
            } else {
                format!("/v1beta/models/{target_model}:generateContent")
            };

            Ok(TranscodedRequest {
                protocol,
                path,
                target_model,
                stream,
                body: Value::Object(body),
                extra_headers: Vec::new(),
            })
        }
        UpstreamProtocol::Ollama => {
            let mut ollama_messages = Vec::new();
            for msg in messages {
                let raw_role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
                let role = match raw_role {
                    "developer" => "system",
                    "function" => "tool",
                    other => other,
                };
                let content = extract_text_content(msg.get("content"));
                let mut item = json!({
                    "role": role,
                    "content": content,
                });
                if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                    let mut converted = Vec::new();
                    for tc in tcs {
                        let func = tc.get("function").unwrap_or(tc);
                        if let Some(name) = func.get("name").and_then(Value::as_str) {
                            converted.push(json!({
                                "function": {
                                    "name": name,
                                    "arguments": parse_tool_arguments(func.get("arguments")),
                                }
                            }));
                        }
                    }
                    if !converted.is_empty()
                        && let Some(obj) = item.as_object_mut()
                    {
                        obj.insert("tool_calls".to_string(), Value::Array(converted));
                    }
                }
                ollama_messages.push(item);
            }

            let mut body = Map::new();
            body.insert("model".to_string(), Value::String(target_model.clone()));
            body.insert("messages".to_string(), Value::Array(ollama_messages));
            body.insert("stream".to_string(), Value::Bool(stream));
            if let Some(tools) = req.get("tools") {
                body.insert("tools".to_string(), tools.clone());
            }
            if let Some(temp) = req.get("temperature").and_then(Value::as_f64) {
                body.insert("options".to_string(), json!({ "temperature": temp }));
            }

            Ok(TranscodedRequest {
                protocol,
                path: "/api/chat".to_string(),
                target_model,
                stream,
                body: Value::Object(body),
                extra_headers: Vec::new(),
            })
        }
    }
}

#[must_use]
pub fn transcode_stream_event(
    protocol: UpstreamProtocol,
    stream_id: &str,
    model: &str,
    raw: &Value,
) -> StreamTranscodeResult {
    match protocol {
        UpstreamProtocol::OpenAi => {
            let text_delta = raw
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("delta"))
                .and_then(|d| d.get("content"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let done = raw
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("finish_reason"))
                .is_some_and(|fr| !fr.is_null());
            StreamTranscodeResult {
                text_delta,
                sse_frames: vec![format!("data: {raw}\n\n")],
                done,
            }
        }
        UpstreamProtocol::Anthropic => {
            let ev_type = raw.get("type").and_then(Value::as_str).unwrap_or_default();
            match ev_type {
                "content_block_delta" => {
                    let text = raw
                        .get("delta")
                        .and_then(|d| d.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if text.is_empty() {
                        StreamTranscodeResult::default()
                    } else {
                        StreamTranscodeResult {
                            text_delta: text.to_string(),
                            sse_frames: vec![format_openai_sse_chunk(
                                stream_id,
                                model,
                                Some(text),
                                None,
                            )],
                            done: false,
                        }
                    }
                }
                "message_stop" => StreamTranscodeResult {
                    text_delta: String::new(),
                    sse_frames: vec![format_openai_sse_chunk(
                        stream_id,
                        model,
                        None,
                        Some("stop"),
                    )],
                    done: true,
                },
                _ => StreamTranscodeResult::default(),
            }
        }
        UpstreamProtocol::Gemini => {
            let mut text_parts = Vec::new();
            let cand = raw
                .get("candidates")
                .and_then(Value::as_array)
                .and_then(|c| c.first());

            if let Some(parts) = cand
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        text_parts.push(t);
                    }
                }
            }

            let finish_reason = cand
                .and_then(|c| c.get("finishReason"))
                .and_then(Value::as_str)
                .map(|r| match r {
                    "MAX_TOKENS" => "length",
                    "SAFETY" => "content_filter",
                    _ => "stop",
                });

            let text_delta = text_parts.join("");
            let mut sse_frames = Vec::new();
            if !text_delta.is_empty() || finish_reason.is_some() {
                sse_frames.push(format_openai_sse_chunk(
                    stream_id,
                    model,
                    (!text_delta.is_empty()).then_some(text_delta.as_str()),
                    finish_reason,
                ));
            }
            StreamTranscodeResult {
                text_delta,
                sse_frames,
                done: finish_reason.is_some(),
            }
        }
        UpstreamProtocol::Ollama => {
            let text_delta = raw
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_str)
                .or_else(|| raw.get("response").and_then(Value::as_str))
                .unwrap_or_default()
                .to_string();
            let done = raw.get("done").and_then(Value::as_bool).unwrap_or(false);
            let mut sse_frames = Vec::new();
            if !text_delta.is_empty() {
                sse_frames.push(format_openai_sse_chunk(
                    stream_id,
                    model,
                    Some(&text_delta),
                    None,
                ));
            }
            if done {
                sse_frames.push(format_openai_sse_chunk(
                    stream_id,
                    model,
                    None,
                    Some("stop"),
                ));
            }
            StreamTranscodeResult {
                text_delta,
                sse_frames,
                done,
            }
        }
    }
}

pub fn transcode_to_openai_response(
    protocol: UpstreamProtocol,
    model: &str,
    raw: &Value,
) -> Result<Value, String> {
    let created = now_unix_secs();

    match protocol {
        UpstreamProtocol::OpenAi => Ok(raw.clone()),
        UpstreamProtocol::Anthropic => {
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();

            if let Some(blocks) = raw.get("content").and_then(Value::as_array) {
                for (idx, block) in blocks.iter().enumerate() {
                    match block.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            if let Some(t) = block.get("text").and_then(Value::as_str) {
                                text_parts.push(t.to_string());
                            }
                        }
                        Some("tool_use") => {
                            let id = block
                                .get("id")
                                .and_then(Value::as_str)
                                .map_or_else(|| format!("call_{idx}"), ToOwned::to_owned);
                            let name = block
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown_tool");
                            let args_str = block
                                .get("input")
                                .map_or_else(|| "{}".to_string(), Value::to_string);
                            tool_calls.push(json!({
                                "id": id,
                                "type": "function",
                                "function": {
                                    "name": name,
                                    "arguments": args_str,
                                }
                            }));
                        }
                        _ => {}
                    }
                }
            }

            let finish_reason = match raw.get("stop_reason").and_then(Value::as_str) {
                Some("tool_use") => "tool_calls",
                Some("max_tokens") => "length",
                _ => "stop",
            };

            let prompt_tokens = raw
                .get("usage")
                .and_then(|u| u.get("input_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let completion_tokens = raw
                .get("usage")
                .and_then(|u| u.get("output_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let mut msg = Map::new();
            msg.insert("role".to_string(), json!("assistant"));
            if text_parts.is_empty() && !tool_calls.is_empty() {
                msg.insert("content".to_string(), Value::Null);
            } else {
                msg.insert("content".to_string(), Value::String(text_parts.join("")));
            }
            if !tool_calls.is_empty() {
                msg.insert("tool_calls".to_string(), Value::Array(tool_calls));
            }

            let resp_id = raw
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("chatcmpl-nullgate-anthropic");
            let resp_model = raw.get("model").and_then(Value::as_str).unwrap_or(model);

            Ok(json!({
                "id": resp_id,
                "object": "chat.completion",
                "created": created,
                "model": resp_model,
                "choices": [{
                    "index": 0,
                    "message": Value::Object(msg),
                    "finish_reason": finish_reason,
                }],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens.saturating_add(completion_tokens),
                }
            }))
        }
        UpstreamProtocol::Gemini => {
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();

            if let Some(parts) = raw
                .get("candidates")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            {
                for (idx, part) in parts.iter().enumerate() {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    }
                    if let Some(fc) = part.get("functionCall")
                        && let Some(name) = fc.get("name").and_then(Value::as_str)
                    {
                        let args_str = fc
                            .get("args")
                            .map_or_else(|| "{}".to_string(), Value::to_string);
                        tool_calls.push(json!({
                            "id": format!("call_gemini_{idx}"),
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": args_str,
                            }
                        }));
                    }
                }
            }

            let finish_reason = if !tool_calls.is_empty() {
                "tool_calls"
            } else {
                match raw
                    .get("candidates")
                    .and_then(Value::as_array)
                    .and_then(|c| c.first())
                    .and_then(|c| c.get("finishReason"))
                    .and_then(Value::as_str)
                {
                    Some("MAX_TOKENS") => "length",
                    Some("SAFETY") => "content_filter",
                    _ => "stop",
                }
            };

            let prompt_tokens = raw
                .get("usageMetadata")
                .and_then(|u| u.get("promptTokenCount"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let completion_tokens = raw
                .get("usageMetadata")
                .and_then(|u| u.get("candidatesTokenCount"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let total_tokens = raw
                .get("usageMetadata")
                .and_then(|u| u.get("totalTokenCount"))
                .and_then(Value::as_u64)
                .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));

            let mut msg = Map::new();
            msg.insert("role".to_string(), json!("assistant"));
            if text_parts.is_empty() && !tool_calls.is_empty() {
                msg.insert("content".to_string(), Value::Null);
            } else {
                msg.insert("content".to_string(), Value::String(text_parts.join("")));
            }
            if !tool_calls.is_empty() {
                msg.insert("tool_calls".to_string(), Value::Array(tool_calls));
            }

            Ok(json!({
                "id": "chatcmpl-nullgate-gemini",
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": Value::Object(msg),
                    "finish_reason": finish_reason,
                }],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": total_tokens,
                }
            }))
        }
        UpstreamProtocol::Ollama => {
            let content = raw
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_str)
                .or_else(|| raw.get("response").and_then(Value::as_str))
                .unwrap_or_default();

            let mut tool_calls = Vec::new();
            if let Some(tcs) = raw
                .get("message")
                .and_then(|m| m.get("tool_calls"))
                .and_then(Value::as_array)
            {
                for (idx, tc) in tcs.iter().enumerate() {
                    let func = tc.get("function").unwrap_or(tc);
                    if let Some(name) = func.get("name").and_then(Value::as_str) {
                        let args_str = func
                            .get("arguments")
                            .map_or_else(|| "{}".to_string(), Value::to_string);
                        tool_calls.push(json!({
                            "id": format!("call_ollama_{idx}"),
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": args_str,
                            }
                        }));
                    }
                }
            }

            let prompt_tokens = raw
                .get("prompt_eval_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let completion_tokens = raw.get("eval_count").and_then(Value::as_u64).unwrap_or(0);
            let finish_reason = if !tool_calls.is_empty() {
                "tool_calls"
            } else {
                "stop"
            };

            let mut msg = Map::new();
            msg.insert("role".to_string(), json!("assistant"));
            msg.insert("content".to_string(), Value::String(content.to_string()));
            if !tool_calls.is_empty() {
                msg.insert("tool_calls".to_string(), Value::Array(tool_calls));
            }

            let resp_model = raw.get("model").and_then(Value::as_str).unwrap_or(model);

            Ok(json!({
                "id": "chatcmpl-nullgate-ollama",
                "object": "chat.completion",
                "created": created,
                "model": resp_model,
                "choices": [{
                    "index": 0,
                    "message": Value::Object(msg),
                    "finish_reason": finish_reason,
                }],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens.saturating_add(completion_tokens),
                }
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcodes_openai_request_and_response_for_anthropic_with_tools() {
        let req = json!({
            "model": "claude-3-7-sonnet",
            "temperature": 0.2,
            "max_tokens": 512,
            "messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "Check weather in Tehran"}
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Fetch weather",
                    "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}
                }
            }]
        });

        let out = transcode_openai_request(UpstreamProtocol::Anthropic, &req, None)
            .expect("anthropic transcode");
        assert_eq!(out.path, "/v1/messages");
        assert!(!out.stream);
        assert_eq!(out.body["system"], "Be concise.");
        assert_eq!(out.body["tools"][0]["name"], "get_weather");
        assert!(out.body["tools"][0]["input_schema"].is_object());

        let anthropic_resp = json!({
            "id": "msg_123",
            "model": "claude-3-7-sonnet",
            "stop_reason": "tool_use",
            "content": [{
                "type": "tool_use",
                "id": "toolu_1",
                "name": "get_weather",
                "input": {"city": "Tehran"}
            }],
            "usage": {"input_tokens": 42, "output_tokens": 18}
        });
        let openai_resp = transcode_to_openai_response(
            UpstreamProtocol::Anthropic,
            "claude-3-7-sonnet",
            &anthropic_resp,
        )
        .expect("openai resp");
        assert_eq!(openai_resp["object"], "chat.completion");
        assert_eq!(openai_resp["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(
            openai_resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
            "get_weather"
        );
        assert_eq!(openai_resp["usage"]["total_tokens"], 60);
    }

    #[test]
    fn transcodes_openai_request_and_response_for_gemini_and_ollama() {
        let req = json!({
            "model": "gpt-5",
            "messages": [
                {"role": "system", "content": "Answer clearly."},
                {"role": "user", "content": "Explain QUIC"}
            ]
        });

        let gem_req =
            transcode_openai_request(UpstreamProtocol::Gemini, &req, Some("gemini-2.5-pro"))
                .expect("gemini transcode");
        assert_eq!(gem_req.path, "/v1beta/models/gemini-2.5-pro:generateContent");
        assert_eq!(
            gem_req.body["systemInstruction"]["parts"][0]["text"],
            "Answer clearly."
        );

        let gem_resp = json!({
            "candidates": [{
                "finishReason": "STOP",
                "content": {"parts": [{"text": "QUIC runs over UDP."}]}
            }],
            "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 8, "totalTokenCount": 20}
        });
        let norm_gem =
            transcode_to_openai_response(UpstreamProtocol::Gemini, "gemini-2.5-pro", &gem_resp)
                .expect("gemini resp");
        assert_eq!(
            norm_gem["choices"][0]["message"]["content"],
            "QUIC runs over UDP."
        );
        assert_eq!(norm_gem["usage"]["total_tokens"], 20);

        let ollama_req =
            transcode_openai_request(UpstreamProtocol::Ollama, &req, Some("qwen2.5:1.5b"))
                .expect("ollama transcode");
        assert_eq!(ollama_req.path, "/api/chat");
        assert_eq!(ollama_req.body["stream"], false);
        assert_eq!(ollama_req.body["model"], "qwen2.5:1.5b");

        let ollama_resp = json!({
            "model": "qwen2.5:1.5b",
            "message": {"role": "assistant", "content": "QUIC is fast."},
            "prompt_eval_count": 15,
            "eval_count": 5
        });
        let norm_ollama =
            transcode_to_openai_response(UpstreamProtocol::Ollama, "qwen2.5:1.5b", &ollama_resp)
                .expect("ollama resp");
        assert_eq!(norm_ollama["choices"][0]["message"]["content"], "QUIC is fast.");
        assert_eq!(norm_ollama["usage"]["total_tokens"], 20);
    }

    #[test]
    fn infers_upstream_protocol_from_name_url_or_model() {
        assert_eq!(
            UpstreamProtocol::infer("anthropic", "https://api.anthropic.com", None),
            UpstreamProtocol::Anthropic
        );
        assert_eq!(
            UpstreamProtocol::infer("google", "https://generativelanguage.googleapis.com", None),
            UpstreamProtocol::Gemini
        );
        assert_eq!(
            UpstreamProtocol::infer("local", "http://127.0.0.1:11434", None),
            UpstreamProtocol::Ollama
        );
        assert_eq!(
            UpstreamProtocol::infer("groq", "https://api.groq.com/openai", Some("gpt-5")),
            UpstreamProtocol::OpenAi
        );
    }

    #[test]
    fn preserves_stream_flag_and_selects_gemini_sse_endpoint() {
        let req = json!({
            "model": "gpt-5",
            "stream": true,
            "messages": [{"role": "user", "content": "Stream hello"}]
        });

        let anth = transcode_openai_request(UpstreamProtocol::Anthropic, &req, None)
            .expect("anthropic stream req");
        assert!(anth.stream);
        assert_eq!(anth.body["stream"], true);

        let gem = transcode_openai_request(UpstreamProtocol::Gemini, &req, Some("gemini-2.5-pro"))
            .expect("gemini stream req");
        assert!(gem.stream);
        assert_eq!(
            gem.path,
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
        );

        let ollama = transcode_openai_request(UpstreamProtocol::Ollama, &req, Some("qwen2.5:1.5b"))
            .expect("ollama stream req");
        assert!(ollama.stream);
        assert_eq!(ollama.body["stream"], true);
    }

    #[test]
    fn transcodes_anthropic_and_gemini_sse_events_to_openai_chunks() {
        let anth_delta = transcode_stream_event(
            UpstreamProtocol::Anthropic,
            "chatcmpl-1",
            "claude-3-7-sonnet",
            &json!({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hello "}}),
        );
        assert_eq!(anth_delta.text_delta, "Hello ");
        assert!(!anth_delta.done);
        assert!(anth_delta.sse_frames[0].contains("chat.completion.chunk"));
        assert!(anth_delta.sse_frames[0].contains("Hello "));

        let anth_stop = transcode_stream_event(
            UpstreamProtocol::Anthropic,
            "chatcmpl-1",
            "claude-3-7-sonnet",
            &json!({"type": "message_stop"}),
        );
        assert!(anth_stop.done);
        assert!(anth_stop.sse_frames[0].contains("\"finish_reason\":\"stop\""));

        let gem_chunk = transcode_stream_event(
            UpstreamProtocol::Gemini,
            "chatcmpl-2",
            "gemini-2.5-pro",
            &json!({
                "candidates": [{
                    "content": {"parts": [{"text": "World"}]},
                    "finishReason": "STOP"
                }]
            }),
        );
        assert_eq!(gem_chunk.text_delta, "World");
        assert!(gem_chunk.done);
        assert!(gem_chunk.sse_frames[0].contains("World"));
        assert!(gem_chunk.sse_frames[0].contains("\"finish_reason\":\"stop\""));
    }

    #[test]
    fn transcodes_ollama_ndjson_events_to_openai_chunks() {
        let tok = transcode_stream_event(
            UpstreamProtocol::Ollama,
            "chatcmpl-3",
            "qwen2.5:1.5b",
            &json!({"message": {"role": "assistant", "content": "Fast"}, "done": false}),
        );
        assert_eq!(tok.text_delta, "Fast");
        assert!(!tok.done);
        assert_eq!(tok.sse_frames.len(), 1);
        assert!(tok.sse_frames[0].contains("Fast"));

        let fin = transcode_stream_event(
            UpstreamProtocol::Ollama,
            "chatcmpl-3",
            "qwen2.5:1.5b",
            &json!({"message": {"role": "assistant", "content": ""}, "done": true}),
        );
        assert!(fin.done);
        assert_eq!(fin.sse_frames.len(), 1);
        assert!(fin.sse_frames[0].contains("\"finish_reason\":\"stop\""));
    }
}
