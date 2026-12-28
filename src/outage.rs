use bytes::Bytes;
use http_body_util::Full;
use hyper::header;
use hyper::{Method, Response, StatusCode, Uri};
use serde_json::{json, Value};
use std::time::Duration;
use super::{json_error, normalize_host, proxy_upstream, query_param, State};

const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const CACHE_TTL: Duration = Duration::from_secs(60);

fn json_ct(body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn attr(seg: &str, key: &str) -> Option<String> {
    let i = seg.find(key)? + key.len();
    let rest = &seg[i..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn slice_from(s: &str, start: usize, max_len: usize) -> &str {
    let mut end = (start + max_len).min(s.len());
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    &s[start..end]
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&ndash;", "–")
        .replace("&mdash;", "—")
        .replace("&nbsp;", " ")
        .replace("&laquo;", "«")
        .replace("&raquo;", "»")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn slug_candidates(host: &str) -> Vec<String> {
    let h = host.trim_start_matches("www.");
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !out.contains(&s) {
            out.push(s);
        }
    };
    if !h.is_empty() && h.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':') {
        return out;
    }
    match h {
        "t.me" | "telegram.me" => push("telegram".into()),
        "x.com" | "twitter.com" => push("x".into()),
        "youtu.be" => push("youtube".into()),
        _ => {}
    }
    let labels: Vec<&str> = h.split('.').filter(|x| !x.is_empty()).collect();
    if labels.len() >= 2 {
        let name = labels[labels.len() - 2].to_ascii_lowercase();
        push(name.clone());
        if labels.len() >= 3 {
            let sub = labels[labels.len() - 3].to_ascii_lowercase();
            if sub.len() > 1 && sub != "www" && !sub.chars().all(|c| c.is_ascii_digit()) {
                push(sub);
            }
        }
        if name.len() > 3 && name.ends_with("bank") {
            // alfa-bank.ru уже даёт alfa-bank; сбербанк-онлайн и т.п. пробуем без суффикса
            push(name.trim_end_matches("-bank").to_string());
        }
    }
    if !h.is_empty() && !h.chars().all(|c| c.is_ascii_digit() || c == '.') {
        push(h.to_ascii_lowercase());
    }
    out
}

fn parse_detector404(html: &str) -> Option<Value> {
    let i = html.find("class=\"llm\"")?;
    let seg = slice_from(html, i, 24_000);
    let level = attr(seg, "data-level=\"").unwrap_or_default();
    let sum_open = seg.find("<summary>")?;
    let span_open = seg[sum_open..].find("<span>")? + sum_open + 6;
    let span_close = seg[span_open..].find("</span>")? + span_open;
    let summary = strip_tags(&seg[span_open..span_close]);
    let body_start = seg.find("llm-body").unwrap_or(0);
    let body = slice_from(seg, body_start, 6000);
    let mut paragraphs: Vec<String> = Vec::new();
    let mut pos = 0;
    while paragraphs.len() < 3 {
        let Some(a) = body[pos..].find("<p>") else { break };
        let start = pos + a + 3;
        let Some(b) = body[start..].find("</p>") else { break };
        let text = strip_tags(&body[start..start + b]);
        if !text.is_empty() {
            paragraphs.push(text);
        }
        pos = start + b + 4;
        if pos >= body.len() {
            break;
        }
    }
    let mut cities: Option<u64> = None;
    if let Some(k) = html.find("down_cities_count") {
        let tail = slice_from(html, k, 120);
        if let Some(v) = tail.find("\"value\"") {
            let digits: String = tail[v..].chars().filter(|c| c.is_ascii_digit()).take(6).collect();
            if !digits.is_empty() {
                cities = digits.parse().ok();
            }
        }
    }
    let many = html
        .find("Много жалоб пользователей")
        .map(|k| {
            let tail = slice_from(html, k, 200);
            tail.contains("true")
        });
    Some(json!({
        "found": true,
        "level": level,
        "summary": summary,
        "detail": paragraphs.first().cloned().unwrap_or_default(),
        "extra": paragraphs.get(1).cloned().unwrap_or_default(),
        "down_cities": cities,
        "many_complaints": many,
    }))
}

async fn fetch_page(state: &State, host: &str, path: &str) -> Result<(StatusCode, String), ()> {
    let fut = proxy_upstream(state, host.to_string(), 443, path.to_string(), Method::GET, None, Bytes::new(), Vec::new());
    match tokio::time::timeout(FETCH_TIMEOUT, fut).await {
        Ok(Ok((status, _ct, bytes))) => Ok((status, String::from_utf8_lossy(&bytes).into_owned())),
        _ => Err(()),
    }
}

async fn check_detector404(state: &State, host: &str) -> Value {
    let mut last_url = "https://detector404.ru/".to_string();
    let candidates = slug_candidates(host);
    if candidates.is_empty() {
        return json!({"ok": false, "error": "ip_not_supported", "url": last_url, "engine": "Detector404"});
    }
    for slug in candidates {
        let path = format!("/{}", slug);
        let url = format!("https://detector404.ru{}", path);
        let Ok((_status, html)) = fetch_page(state, "detector404.ru", &path).await else {
            return json!({"ok": false, "error": "network", "url": url});
        };
        if let Some(mut v) = parse_detector404(&html) {
            v["ok"] = json!(true);
            v["url"] = json!(url);
            v["slug"] = json!(slug);
            v["engine"] = json!("Detector404");
            return v;
        }
        last_url = url;
    }
    json!({"ok": false, "error": "not_found", "url": last_url, "engine": "Detector404"})
}

fn parse_downdetector(html: &str) -> Option<Value> {
    let low = html.to_ascii_lowercase();
    if low.contains("cf_chl") || low.contains("just a moment") || low.contains("__cf_chl") {
        return None;
    }
    let mut status = String::new();
    for key in ["\"status\":\"", "data-status=\"", "\"currentStatus\":\""] {
        if let Some(i) = html.find(key) {
            let rest = &html[i + key.len()..];
            if let Some(end) = rest.find('"') {
                let val = rest[..end].to_ascii_lowercase();
                if val.len() <= 40 && val.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ') {
                    status = val;
                    break;
                }
            }
        }
    }
    if status.is_empty() {
        for (needle, label) in [("No current problems", "no_problems"), ("User reports indicate no current problems", "no_problems"), ("Problems at ", "problems"), ("possible outage", "outage")] {
            if html.contains(needle) {
                status = label.to_string();
                break;
            }
        }
    }
    if status.is_empty() {
        return None;
    }
    let level = if status.contains("outage") || status.contains("down") || status.contains("problems at") {
        "bad"
    } else if status.contains("degraded") || status.contains("warn") {
        "warn"
    } else {
        "good"
    };
    Some(json!({"found": true, "status": status, "level": level}))
}

async fn check_downdetector(state: &State, host: &str) -> Value {
    let mut last_url = "https://downdetector.com/".to_string();
    let candidates = slug_candidates(host);
    if candidates.is_empty() {
        return json!({"ok": false, "error": "ip_not_supported", "url": last_url, "engine": "Downdetector"});
    }
    for slug in candidates {
        let path = format!("/status/{}/", slug);
        let url = format!("https://downdetector.com{}", path);
        let Ok((status, html)) = fetch_page(state, "downdetector.com", &path).await else {
            return json!({"ok": false, "error": "network", "url": url, "engine": "Downdetector"});
        };
        last_url = url.clone();
        if let Some(mut v) = parse_downdetector(&html) {
            v["ok"] = json!(true);
            v["url"] = json!(url);
            v["slug"] = json!(slug);
            v["engine"] = json!("Downdetector");
            return v;
        }
        if status == StatusCode::FORBIDDEN || status == StatusCode::SERVICE_UNAVAILABLE || html.to_ascii_lowercase().contains("cf_chl") {
            return json!({
                "ok": false,
                "error": "blocked",
                "url": url,
                "engine": "Downdetector",
                "note": "Страница Downdetector закрыта проверкой Cloudflare для серверных запросов — откройте ссылку в браузере."
            });
        }
    }
    json!({
        "ok": false,
        "error": "not_found",
        "url": last_url,
        "engine": "Downdetector",
        "note": "Сервис не найден на Downdetector по этому домену — откройте сайт и найдите вручную."
    })
}

pub async fn handle_outage(state: &State, uri: Uri) -> Response<Full<Bytes>> {
    let Some(host) = query_param(uri.query().unwrap_or(""), "host").and_then(|h| normalize_host(&h)) else {
        return json_error("bad_host");
    };
    {
        let cache = state.outage_cache.lock().await;
        if let Some((at, body)) = cache.get(&host) {
            if at.elapsed() < CACHE_TTL {
                return json_ct(body.clone());
            }
        }
    }
    let (d404, dd) = tokio::join!(check_detector404(state, &host), check_downdetector(state, &host));
    let body = json!({
        "host": host,
        "detector404": d404,
        "downdetector": dd,
    })
    .to_string();
    state.outage_cache.lock().await.insert(host, (std::time::Instant::now(), body.clone()));
    json_ct(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_for_domains() {
        assert_eq!(slug_candidates("google.com")[0], "google");
        assert_eq!(slug_candidates("www.youtube.com")[0], "youtube");
        assert_eq!(slug_candidates("web.telegram.org")[0], "telegram");
        assert_eq!(slug_candidates("sberbank.ru")[0], "sberbank");
        assert_eq!(slug_candidates("alfa-bank.ru")[0], "alfa-bank");
        assert!(slug_candidates("t.me").contains(&"telegram".to_string()));
        assert!(slug_candidates("1.1.1.1").is_empty());
    }

    #[test]
    fn parses_detector404_page() {
        let html = r#"<html><body><section class="llm" data-level="good">
            <details><summary><span>Google: жалоб мало             </span></summary>
            <div class="llm-body"><p>По данным Detector404, на 26.12.2026 поступают единичные жалобы на работу сервиса Google.</p>
            <p>Регионы с наибольшей долей жалоб: Москва — 38%.</p></div></details></section>
            {"@type": "PropertyValue", "name": "down_cities_count", "value": 1 }
            {"@type": "PropertyValue", "name": "Много жалоб пользователей", "value": false }</body></html>"#;
        let v = parse_detector404(html).expect("должен распарситься");
        assert_eq!(v["level"], "good");
        assert_eq!(v["summary"], "Google: жалоб мало");
        assert!(v["detail"].as_str().unwrap().contains("единичные жалобы"));
        assert_eq!(v["down_cities"], 1);
        assert_eq!(v["many_complaints"], false);
        assert!(parse_detector404("<html>404</html>").is_none());
        // срез не должен паниковать на многобайтовых символах
        let long = format!("<section class=\"llm\" data-level=\"warn\"><summary><span>Тест: сбой — {}…</span></summary><div class=\"llm-body\"><p>Привет мир</p></div></section>{}", "я", "ё".repeat(30_000));
        assert!(parse_detector404(&long).is_some());
    }

    #[test]
    fn parses_downdetector() {
        assert!(parse_downdetector("<html><head><title>Just a moment...</title><script>cf_chl</script></html>").is_none());
        assert!(parse_downdetector("<html><body>No current problems for Telegram</body></html>").is_some());
        let v = parse_downdetector(r#"<html><script>{"status":"outage"}</script></html>"#).unwrap();
        assert_eq!(v["level"], "bad");
    }
}
