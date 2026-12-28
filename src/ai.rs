use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header;
use hyper::body::Incoming;
use hyper::{Method, Response, StatusCode, Uri};
use serde_json::{json, Value};
use url::Url;
use super::{json_body, json_error, proxy_upstream, State};

const MAX_AI_BODY: usize = 256 * 1024;
const AI_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

fn host_allowed(host: &str) -> bool {
    if std::env::var("ANWSC_AI_ALLOW_ANY").ok().as_deref() == Some("1") {
        return true;
    }
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "api.openai.com"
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

pub async fn handle_ai(body: Incoming, same_origin: bool, state: &State) -> Response<Full<Bytes>> {
    if !same_origin {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"forbidden")))
            .expect("response");
    }
    let Ok(collected) = Limited::new(body, MAX_AI_BODY).collect().await else {
        return json_error("bad_request");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
        return json_error("bad_request");
    };
    let Some(base) = v.get("base").and_then(|x| x.as_str()) else {
        return json_error("bad_base");
    };
    let Ok(parsed) = Url::parse(base.trim()) else {
        return json_error("bad_base");
    };
    if parsed.scheme() != "https" {
        return json_error("bad_base");
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return json_error("bad_base");
    };
    if !host_allowed(&host) {
        return json_error("host_not_allowed");
    }
    let Some(model) = v.get("model").and_then(|x| x.as_str()).map(|s| s.trim()) else {
        return json_error("bad_model");
    };
    if model.is_empty() || model.len() > 120 || model.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return json_error("bad_model");
    }
    let Some(api_key) = v.get("apiKey").and_then(|x| x.as_str()).map(|s| s.trim()) else {
        return json_error("no_key");
    };
    if api_key.is_empty() || api_key.len() > 400 || api_key.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return json_error("no_key");
    }
    let Some(messages) = v.get("messages").and_then(|x| x.as_array()) else {
        return json_error("bad_messages");
    };
    if messages.is_empty() || messages.len() > 24 {
        return json_error("bad_messages");
    }
    let mut clean_msgs: Vec<Value> = Vec::new();
    let mut total_len = 0usize;
    for m in messages {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("user");
        if !matches!(role, "system" | "user" | "assistant") {
            return json_error("bad_messages");
        }
        let Some(content) = m.get("content").and_then(|c| c.as_str()) else {
            return json_error("bad_messages");
        };
        total_len += content.len();
        if total_len > 60_000 {
            return json_error("too_long");
        }
        clean_msgs.push(json!({"role": role, "content": content}));
    }

    let base_path = parsed.path().trim_end_matches('/');
    let path = if base_path.ends_with("/chat/completions") {
        base_path.to_string()
    } else {
        format!("{}/chat/completions", base_path)
    };
    if path.len() > 300 {
        return json_error("bad_base");
    }
    let mut payload = json!({
        "model": model,
        "messages": clean_msgs,
        "temperature": v.get("temperature").and_then(|t| t.as_f64()).unwrap_or(0.2).clamp(0.0, 1.5),
        "stream": false,
    });
    if let Some(mt) = v.get("maxTokens").and_then(|t| t.as_u64()) {
        payload["max_tokens"] = json!(mt.clamp(64, 4096));
    }
    let body_bytes = Bytes::from(payload.to_string());

    let mut extra: Vec<(&'static str, String)> = vec![("authorization", format!("Bearer {}", api_key))];
    if host == "generativelanguage.googleapis.com" {
        extra.push(("x-goog-api-key", api_key.to_string()));
    }
    let fut = proxy_upstream(
        state,
        host.clone(),
        443,
        path,
        Method::POST,
        Some("application/json".to_string()),
        body_bytes,
        extra,
    );
    match tokio::time::timeout(AI_TIMEOUT, fut).await {
        Ok(Ok((status, _ct, bytes))) => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if status.is_success() {
                json_status(StatusCode::OK, text)
            } else {
                let msg = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|j| {
                        j.pointer("/error/message")
                            .and_then(|m| m.as_str())
                            .map(|s| s.chars().take(300).collect::<String>())
                    })
                    .unwrap_or_else(|| format!("http {}", status.as_u16()));
                json_status(StatusCode::OK, json!({"error": "upstream", "status": status.as_u16(), "message": msg}).to_string())
            }
        }
        Ok(Err(_)) => json_error("network"),
        Err(_) => json_error("timeout"),
    }
}

pub async fn handle_ai_models(uri: Uri, state: &State) -> Response<Full<Bytes>> {
    let Some(base) = super::query_param(uri.query().unwrap_or(""), "base") else {
        return json_error("bad_base");
    };
    let Ok(parsed) = Url::parse(base.trim()) else {
        return json_error("bad_base");
    };
    if parsed.scheme() != "https" {
        return json_error("bad_base");
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return json_error("bad_base");
    };
    if !host_allowed(&host) {
        return json_error("host_not_allowed");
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
        assert!(host_allowed("api.deepseek.com"));
        assert!(host_allowed("openrouter.ai"));
        assert!(host_allowed("generativelanguage.googleapis.com"));
        assert!(!host_allowed("evil.example"));
        assert!(!host_allowed("api.openai.com.evil.example"));
    }
}
