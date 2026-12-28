use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header;
use hyper::{Method, Response, StatusCode, Uri};
use serde_json::{json, Value};
use url::Url;
use super::{json_body, proxy_upstream, proxy_upstream_http, State};

const MAX_AI_BODY: usize = 256 * 1024;
const AI_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

fn bare_host(host: &str) -> String {
    host.trim().trim_end_matches('.').trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase()
}

fn is_private_ipv4(h: &str) -> bool {
    let parts: Vec<u8> = h.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    matches!(parts[0], 10 | 127)
        || (parts[0] == 192 && parts[1] == 168)
        || (parts[0] == 172 && (16..=31).contains(&parts[1]))
        || (parts[0] == 169 && parts[1] == 254)
}

pub fn is_local_host(host: &str) -> bool {
    let h = bare_host(host);
    h == "localhost" || h == "::1" || h == "0.0.0.0" || h == "host.docker.internal" || is_private_ipv4(&h)
}

pub fn host_allowed(host: &str) -> bool {
    if std::env::var("ANWSC_AI_ALLOW_ANY").ok().as_deref() == Some("1") {
        return true;
    }
    let h = bare_host(host);
    if is_local_host(&h) {
        return true;
    }
    matches!(
        h.as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "api.deepseek.com"
            | "openrouter.ai"
            | "api.groq.com"
            | "api.mistral.ai"
            | "api.x.ai"
            | "api.together.xyz"
            | "api.perplexity.ai"
            | "api.cerebras.ai"
            | "generativelanguage.googleapis.com"
    )
}

fn json_status(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn ai_error(code: &str, ru: &str) -> Response<Full<Bytes>> {
    json_status(
        StatusCode::OK,
        json!({"error": code, "message": ru}).to_string(),
    )
}

fn normalize_provider(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "anthropic" | "claude" | "claudecode" | "claude-code" | "claude_code" => "anthropic",
        "ollama" => "ollama",
        "lmstudio" | "lm-studio" | "lm_studio" | "local" => "lmstudio",
        _ => "openai",
    }
}

pub async fn handle_ai(body: Incoming, same_origin: bool, state: &State) -> Response<Full<Bytes>> {
    if !same_origin {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"forbidden")))
            .expect("response");
    }
    let Ok(collected) = Limited::new(body, MAX_AI_BODY).collect().await else {
        return ai_error("bad_request", "Некорректный запрос к AI-сервису.");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
        return ai_error("bad_request", "Некорректный JSON в запросе к AI-сервису.");
    };
    let Some(base) = v.get("base").and_then(|x| x.as_str()) else {
        return ai_error("bad_base", "Не указан базовый URL API.");
    };
    let Ok(parsed) = Url::parse(base.trim()) else {
        return ai_error("bad_base", "Некорректный базовый URL API.");
    };
    let Some(host) = parsed.host_str().map(|h| bare_host(h)) else {
        return ai_error("bad_base", "В базовом URL не указан хост.");
    };
    let is_http = parsed.scheme() == "http";
    if parsed.scheme() != "https" && !(is_http && is_local_host(&host)) {
        return ai_error(
            "bad_base",
            "Базовый URL должен начинаться с https:// (http:// разрешён только для локальных адресов: localhost, 127.0.0.1, 192.168.x.x и др.).",
        );
    }
    if !host_allowed(&host) {
        return ai_error(
            "host_not_allowed",
            "Этот API-хост не в списке разрешённых. Доступны OpenAI, Anthropic (Claude Code), DeepSeek, OpenRouter, Groq, Mistral, xAI, Together, Perplexity, Gemini, а также локальные LM Studio и Ollama; для других хостов запустите сервер с ANWSC_AI_ALLOW_ANY=1.",
        );
    }
    let provider = normalize_provider(v.get("provider").and_then(|x| x.as_str()).unwrap_or("openai"));
    let Some(model) = v.get("model").and_then(|x| x.as_str()).map(|s| s.trim()) else {
        return ai_error("bad_model", "Не указана модель AI.");
    };
    if model.is_empty() || model.len() > 120 || model.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return ai_error("bad_model", "Некорректное имя модели.");
    }
    let key_raw = v.get("apiKey").and_then(|x| x.as_str()).map(|s| s.trim()).unwrap_or("");
    if key_raw.len() > 400 || key_raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return ai_error("no_key", "API-ключ или токен содержит недопустимые символы.");
    }
    let key_optional = provider == "ollama" || provider == "lmstudio" || is_local_host(&host);
    if key_raw.is_empty() && !key_optional {
        return ai_error("no_key", "Укажите API-ключ или токен выбранного провайдера.");
    }
    let api_key = key_raw.to_string();
    let Some(messages) = v.get("messages").and_then(|x| x.as_array()) else {
        return ai_error("bad_messages", "Не передана история сообщений.");
    };
    if messages.is_empty() || messages.len() > 32 {
        return ai_error("bad_messages", "История сообщений пуста или слишком длинная (максимум 32 сообщения).");
    }
    let mut clean_msgs: Vec<Value> = Vec::new();
    let mut total_len = 0usize;
    let mut system_parts: Vec<String> = Vec::new();
    for m in messages {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("user");
        if !matches!(role, "system" | "user" | "assistant") {
            return ai_error("bad_messages", "Недопустимая роль сообщения (ожидается system, user или assistant).");
        }
        let Some(content) = m.get("content").and_then(|c| c.as_str()) else {
            return ai_error("bad_messages", "Текст сообщения должен быть строкой.");
        };
        total_len += content.len();
        if total_len > 60_000 {
            return ai_error("too_long", "Сообщение слишком длинное (максимум 60 000 символов).");
        }
        if role == "system" && provider == "anthropic" {
            system_parts.push(content.to_string());
        } else {
            clean_msgs.push(json!({"role": role, "content": content}));
        }
    }
    let temperature = v.get("temperature").and_then(|t| t.as_f64()).unwrap_or(0.2).clamp(0.0, 1.5);
    let max_tokens = v.get("maxTokens").and_then(|t| t.as_u64()).unwrap_or(1024).clamp(64, 4096);
    let base_path = parsed.path().trim_end_matches('/');
    let port = parsed.port_or_known_default().unwrap_or(if is_http { 80 } else { 443 });
    let (path, payload, mut extra): (String, Value, Vec<(&'static str, String)>) = match provider {
        "anthropic" => {
            let path = if base_path.ends_with("/messages") {
                base_path.to_string()
            } else if base_path.ends_with("/v1") {
                format!("{}/messages", base_path)
            } else {
                format!("{}/v1/messages", base_path)
            };
            let mut p = json!({
                "model": model,
                "max_tokens": max_tokens,
                "messages": clean_msgs,
                "temperature": temperature,
            });
            if !system_parts.is_empty() {
                p["system"] = json!(system_parts.join("\n\n"));
            }
            (
                path,
                p,
                vec![
                    ("x-api-key", api_key.clone()),
                    ("anthropic-version", "2023-06-01".to_string()),
                ],
            )
        }
        "ollama" => {
            let path = if base_path.ends_with("/api/chat") {
                base_path.to_string()
            } else if base_path.ends_with("/api") {
                format!("{}/chat", base_path)
            } else {
                format!("{}/api/chat", base_path)
            };
            let p = json!({
                "model": model,
                "messages": clean_msgs,
                "stream": false,
                "options": {"temperature": temperature},
            });
            let mut h: Vec<(&'static str, String)> = vec![];
            if !api_key.is_empty() {
                h.push(("authorization", format!("Bearer {}", api_key)));
            }
            (path, p, h)
        }
        _ => {
            let path = if base_path.ends_with("/chat/completions") {
                base_path.to_string()
            } else {
                format!("{}/chat/completions", base_path)
            };
            let mut p = json!({
                "model": model,
                "messages": clean_msgs,
                "temperature": temperature,
                "stream": false,
                "max_tokens": max_tokens,
            });
            if provider == "lmstudio" {
                p.as_object_mut().map(|o| o.remove("max_tokens"));
            }
            let mut h: Vec<(&'static str, String)> = vec![];
            if !api_key.is_empty() {
                h.push(("authorization", format!("Bearer {}", api_key)));
            }
            if host == "generativelanguage.googleapis.com" {
                h.push(("x-goog-api-key", api_key.clone()));
            }
            (path, p, h)
        }
    };
    if path.len() > 300 {
        return ai_error("bad_base", "Слишком длинный путь базового URL.");
    }
    extra.push(("accept", "application/json".to_string()));
    let body_bytes = Bytes::from(payload.to_string());
    let content_type = Some("application/json".to_string());
    let fut = async {
        if is_http {
            proxy_upstream_http(host.clone(), port, path, Method::POST, content_type, body_bytes, extra).await
        } else {
            proxy_upstream(state, host.clone(), port, path, Method::POST, content_type, body_bytes, extra).await
        }
    };
    match tokio::time::timeout(AI_TIMEOUT, fut).await {
        Ok(Ok((status, _ct, bytes))) => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if status.is_success() {
                let normalized = normalize_response(provider, &text, model);
                json_status(StatusCode::OK, normalized)
            } else {
                let msg = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|j| {
                        j.pointer("/error/message")
                            .and_then(|m| m.as_str())
                            .or_else(|| j.get("error").and_then(|m| m.as_str()))
                            .or_else(|| j.get("message").and_then(|m| m.as_str()))
                            .map(|s| s.chars().take(300).collect::<String>())
                    })
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
                json_status(
                    StatusCode::OK,
                    json!({
                        "error": "upstream",
                        "status": status.as_u16(),
                        "message": msg,
                        "message_ru": upstream_error_ru(status.as_u16()),
                    })
                    .to_string(),
                )
            }
        }
        Ok(Err(e)) => ai_error(
            "network",
            &format!("Нет соединения с AI-провайдером: {}. Проверьте адрес, порт и доступность сервиса.", e),
        ),
        Err(_) => ai_error("timeout", "AI-провайдер не ответил вовремя (таймаут 90 секунд). Попробуйте ещё раз или выберите модель поменьше."),
    }
}

fn upstream_error_ru(status: u16) -> String {
    match status {
        400 => "Провайдер отклонил запрос (400): проверьте имя модели и параметры.".into(),
        401 => "Ключ или токен не принят (401). Проверьте API-ключ и выбранного провайдера.".into(),
        403 => "Доступ запрещён (403): ключ не имеет прав или модель недоступна для этого аккаунта.".into(),
        404 => "Модель или адрес API не найдены (404). Проверьте базовый URL и имя модели.".into(),
        429 => "Превышен лимит запросов или закончилась квота (429). Повторите позже.".into(),
        s if s >= 500 => format!("Ошибка на стороне AI-провайдера (HTTP {}). Повторите запрос позже.", s),
        s => format!("AI-провайдер вернул ошибку HTTP {}.", s),
    }
}

fn normalize_response(provider: &str, text: &str, model: &str) -> String {
    let Ok(j) = serde_json::from_str::<Value>(text) else {
        return text.to_string();
    };
    match provider {
        "anthropic" => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(arr) = j.get("content").and_then(|c| c.as_array()) {
                for p in arr {
                    if let Some(t) = p.get("text").and_then(|x| x.as_str()) {
                        parts.push(t.to_string());
                    }
                }
            }
            if parts.is_empty() {
                if let Some(m) = j.pointer("/error/message").and_then(|x| x.as_str()) {
                    return json!({"error": "upstream", "message": m}).to_string();
                }
            }
            let inp = j.pointer("/usage/input_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
            let outp = j.pointer("/usage/output_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
            json!({
                "model": j.get("model").and_then(|x| x.as_str()).unwrap_or(model),
                "choices": [{"message": {"role": "assistant", "content": parts.join("\n")}}],
                "usage": {"total_tokens": inp + outp, "input_tokens": inp, "output_tokens": outp},
            })
            .to_string()
        }
        "ollama" => {
            let content = j
                .pointer("/message/content")
                .and_then(|x| x.as_str())
                .or_else(|| j.get("response").and_then(|x| x.as_str()))
                .unwrap_or("");
            if let Some(e) = j.get("error").and_then(|x| x.as_str()) {
                return json!({"error": "upstream", "message": e}).to_string();
            }
            let pt = j.get("prompt_eval_count").and_then(|x| x.as_u64()).unwrap_or(0);
            let et = j.get("eval_count").and_then(|x| x.as_u64()).unwrap_or(0);
            json!({
                "model": j.get("model").and_then(|x| x.as_str()).unwrap_or(model),
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": {"total_tokens": pt + et},
            })
            .to_string()
        }
        _ => text.to_string(),
    }
}

pub async fn handle_ai_models(uri: Uri, state: &State) -> Response<Full<Bytes>> {
    let Some(base) = super::query_param(uri.query().unwrap_or(""), "base") else {
        return ai_error("bad_base", "Не указан базовый URL API.");
    };
    let Ok(parsed) = Url::parse(base.trim()) else {
        return ai_error("bad_base", "Некорректный базовый URL API.");
    };
    let Some(host) = parsed.host_str().map(bare_host) else {
        return ai_error("bad_base", "В базовом URL не указан хост.");
    };
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_local_host(&host)) {
        return ai_error("bad_base", "Базовый URL должен начинаться с https:// (http:// разрешён только для локальных адресов).");
    }
    if !host_allowed(&host) {
        return ai_error("host_not_allowed", "Этот API-хост не в списке разрешённых.");
    }
    let _ = state;
    json_body(json!({"allowed": true, "host": host}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_hosts_allowlist() {
        assert!(host_allowed("api.openai.com"));
        assert!(host_allowed("api.anthropic.com"));
        assert!(host_allowed("api.deepseek.com"));
        assert!(host_allowed("openrouter.ai"));
        assert!(host_allowed("generativelanguage.googleapis.com"));
        assert!(host_allowed("localhost"));
        assert!(host_allowed("127.0.0.1"));
        assert!(host_allowed("192.168.1.50"));
        assert!(!host_allowed("evil.example"));
        assert!(!host_allowed("api.openai.com.evil.example"));
        assert!(!is_local_host("not-local.example"));
        assert!(is_local_host("10.0.0.5"));
        assert!(!is_local_host("8.8.8.8"));
    }

    #[test]
    fn normalizes_anthropic_and_ollama() {
        let a = normalize_response(
            "anthropic",
            r#"{"model":"claude-test","content":[{"type":"text","text":"Привет"}],"usage":{"input_tokens":3,"output_tokens":4}}"#,
            "claude",
        );
        let av: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(av["choices"][0]["message"]["content"], "Привет");
        assert_eq!(av["usage"]["total_tokens"], 7);
        let o = normalize_response(
            "ollama",
            r#"{"model":"llama3","message":{"role":"assistant","content":"Ответ"},"prompt_eval_count":2,"eval_count":5}"#,
            "llama3",
        );
        let ov: Value = serde_json::from_str(&o).unwrap();
        assert_eq!(ov["choices"][0]["message"]["content"], "Ответ");
        assert_eq!(ov["usage"]["total_tokens"], 7);
    }

    #[test]
    fn provider_normalization() {
        assert_eq!(normalize_provider("claude-code"), "anthropic");
        assert_eq!(normalize_provider("lmstudio"), "lmstudio");
        assert_eq!(normalize_provider("ollama"), "ollama");
        assert_eq!(normalize_provider("whatever"), "openai");
    }
}
