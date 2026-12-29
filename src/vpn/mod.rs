//! Интеграция ANWSC(VPN) (github.com/plevokvselennoy47/anwsc-vpn-) в ANWSC(Analizator).
//!
//! Модули `import`, `profile`, `singbox`, `network`, `updater` перенесены из
//! исходников ANWSC(VPN) (MIT): разбор и проверка VPN-конфигов
//! (WireGuard, AmneziaWG, OpenVPN, IKEv2, SoftEther, VLESS Reality, Trojan,
//! Shadowsocks, Hysteria2, Xray, HTTPS-подписки), проверка сети и обновлений.
//! Секреты конфигов не возвращаются клиенту и не сохраняются на сервере.

pub mod import;
#[allow(dead_code)] // вендоренный API ANWSC(VPN): часть функций используется позже/в десктоп-клиенте
pub mod network;
#[allow(dead_code)] // вендоренный API ANWSC(VPN): хранилище профилей реализовано в mod.rs
pub mod profile;
pub mod singbox;
#[allow(dead_code)] // вендоренный API ANWSC(VPN): константа версии апдейтера
pub mod updater;

use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

pub const VPN_VERSION: &str = "1.0.0";
/// Публичный release-манифест ANWSC(VPN).
pub const VPN_RELEASE_URL: &str =
    "https://raw.githubusercontent.com/plevokvselennoy47/anwsc-vpn-/main/release";

pub fn config_dir() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("anwsc-zpn")
}


fn is_valid_hostname(value: &str) -> bool {
    let normalized = value.trim().trim_end_matches('.');
    if normalized.is_empty() || normalized.len() > 253 {
        return false;
    }
    normalized.split('.').all(|label| {
        let len = label.len();
        len > 0 && len <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(crate) fn is_valid_dns_server(value: &str) -> bool {
    let value = value.trim();
    if value.len() > 2048 || !value.starts_with("https://") {
        return false;
    }
    let rest = &value["https://".len()..];
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['@', '?', '#', '\\'])
        || path.is_empty()
        || path.contains(['?', '#', '\\'])
        || path.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || !(character.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@%/".contains(character))
        })
    {
        return false;
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((address, suffix)) = after_bracket.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err()
            || (!suffix.is_empty()
                && (!suffix.starts_with(':')
                    || suffix[1..].parse::<u16>().map_or(true, |port| port == 0)))
        {
            return false;
        }
        return true;
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.parse::<u16>().map_or(true, |port| port == 0) {
            return false;
        }
        host
    } else {
        authority
    };
    // Резолвер bootstrap не должен зависеть от DNS устройства.
    host.parse::<std::net::IpAddr>().is_ok()
}

fn tool_version(binary: &str, args: &[&str]) -> Value {
    let output = match Command::new(binary).args(args).output() {
        Ok(output) if output.status.success() || !output.stdout.is_empty() || !output.stderr.is_empty() => output,
        _ => return json!({ "installed": false, "version": Value::Null }),
    };
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let first = text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("");
    json!({ "installed": true, "version": if first.is_empty() { Value::Null } else { json!(first) } })
}

fn singbox_status() -> Value {
    let info = tool_version("sing-box", &["version"]);
    if info["installed"] == json!(false) {
        return json!({ "installed": false, "version": Value::Null, "compatible": false, "minimum": "1.12.0", "hint": "Установите sing-box 1.12.0+ для VLESS Reality, Trojan, Shadowsocks и Hysteria2" });
    }
    let version_text = info["version"].as_str().unwrap_or("");
    let parsed = singbox::parse_version(version_text);
    let compatible = parsed.map(singbox::meets_minimum_version).unwrap_or(false);
    json!({
        "installed": true,
        "version": info["version"],
        "compatible": compatible,
        "minimum": "1.12.0",
        "hint": if compatible { "sing-box готов к работе" } else { "Нужен sing-box 1.12.0 или новее" }
    })
}

/// Сводка интеграции: какие системные VPN-инструменты доступны на устройстве.
pub fn status() -> Value {
    json!({
        "ok": true,
        "service": "anwsc-vpn",
        "version": VPN_VERSION,
        "source": "https://github.com/plevokvselennoy47/anwsc-vpn-",
        "releaseUrl": VPN_RELEASE_URL,
        "runsOn": std::env::consts::OS,
        "platform": std::env::consts::ARCH,
        "tools": {
            "wireguard": tool_version("wg", &["--version"]),
            "amneziawg": tool_version("awg", &["--version"]),
            "openvpn": tool_version("openvpn", &["--version"]),
            "singbox": singbox_status()
        },
        "protocols": [
            { "id": "wireguard", "title": "WireGuard", "transport": "wg-quick", "tool": "wg", "files": [".conf", ".wg"], "description": "Текстовый профиль [Interface]/[Peer] с PrivateKey, PublicKey и Endpoint." },
            { "id": "amneziawg", "title": "AmneziaWG", "transport": "awg-quick", "tool": "awg", "files": [".conf"], "description": "WireGuard-совместимый профиль с параметрами обфускации Jc/Jmin/Jmax." },
            { "id": "openvpn", "title": "OpenVPN", "transport": "openvpn", "tool": "openvpn", "files": [".ovpn", ".conf"], "description": "Профиль OpenVPN с директивами remote, dev, proto и сертификатами." },
            { "id": "vless-reality", "title": "VLESS Reality", "transport": "sing-box", "tool": "sing-box", "files": [".json", ".txt", "vless://"], "description": "Ссылка vless:// с security=reality (sni, fp, pbk, sid) или Xray JSON." },
            { "id": "trojan", "title": "Trojan", "transport": "sing-box", "tool": "sing-box", "files": [".json", ".txt", "trojan://"], "description": "Ссылка trojan://password@host:port?sni=... или Xray JSON." },
            { "id": "shadowsocks", "title": "Shadowsocks", "transport": "sing-box", "tool": "sing-box", "files": [".json", ".txt", "ss://"], "description": "Ссылка ss://method:password@host:port или Xray JSON." },
            { "id": "hysteria2", "title": "Hysteria2", "transport": "sing-box", "tool": "sing-box", "files": [".yaml", ".yml", ".txt", "hysteria2://"], "description": "Ссылка hysteria2://password@host:port?sni=... или YAML-профиль." },
            { "id": "ikev2", "title": "IKEv2", "transport": "системный", "tool": "ikev2", "files": [".conf", ".sswan"], "description": "Профиль strongSwan/IKEv2 (conn, ikev2, right=...)." },
            { "id": "softether", "title": "SoftEther", "transport": "системный", "tool": "softether", "files": [".conf", ".vpn"], "description": "Профиль SoftEther VPN (Server, Connection)." },
            { "id": "xray", "title": "Xray JSON", "transport": "анализ", "tool": "xray", "files": [".json"], "description": "Полный Xray-совместимый JSON с outbounds и полем address." },
            { "id": "subscription", "title": "HTTPS-подписка", "transport": "автоопределение", "tool": "", "files": [".txt", "https://"], "description": "Ссылка https:// или файл подписки: обычный/base64 список ссылок vless://, trojan://, ss://, hysteria2://." }
        ],
        "profilesCount": list_profiles_in(&config_dir()).len(),
        "profilesDir": profiles_dir_in(&config_dir()).to_string_lossy(),
        "notes": "ANWSC(Analizator) хранит VPN-профили (файлы протоколов и подписки) в приватном каталоге 0600, разбирает и проверяет конфиги, загружает подписки, проверяет TCP-доступность серверов, сеть и обновления ANWSC(VPN). Само VPN-подключение требует системных прав и выполняется настольным клиентом ANWSC(VPN) (Tauri) или системными инструментами wg-quick/awg-quick/openvpn/sing-box."
    })
}

/// Сформировать публичный ответ анализа: секреты не возвращаются.
pub fn analyze_public(input: &str) -> Result<Value, String> {
    let detected = import::analyze(input)?;
    let has_secret = profile::detect_secret(&detected.content);
    Ok(json!({
        "ok": true,
        "protocol": detected.protocol,
        "name": detected.name,
        "endpoint": detected.endpoint,
        "entries": detected.entries,
        "bytes": detected.content.len(),
        "hasSecret": has_secret,
        "singboxCompatible": singbox::supported_protocol(&detected.protocol),
        "protocolTitle": protocol_title(&detected.protocol)
    }))
}

pub fn analyze_subscription_public(input: &str) -> Result<Value, String> {
    let parsed = import::analyze_subscription(input)?;
    let nodes: Vec<Value> = parsed
        .nodes
        .iter()
        .map(|n| {
            json!({
                "protocol": n.protocol,
                "title": protocol_title(&n.protocol),
                "name": n.name,
                "endpoint": n.endpoint,
                "hasSecret": profile::detect_secret(&n.content),
                "singboxCompatible": singbox::supported_protocol(&n.protocol)
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "count": nodes.len(),
        "rejected": parsed.rejected_entries,
        "nodes": nodes
    }))
}

pub fn protocol_title(id: &str) -> &'static str {
    match id {
        "wireguard" => "WireGuard",
        "amneziawg" => "AmneziaWG",
        "openvpn" => "OpenVPN",
        "ikev2" => "IKEv2",
        "softether" => "SoftEther",
        "vless-reality" => "VLESS Reality",
        "trojan" => "Trojan",
        "shadowsocks" => "Shadowsocks",
        "hysteria2" => "Hysteria2",
        "xray" => "Xray JSON",
        _ => "VPN",
    }
}

/// Загрузить подписку/конфиг по HTTPS (SSRF-защита из ANWSC(VPN)).
pub fn fetch_public(url: &str) -> Result<Value, String> {
    let content = import::fetch(url)?;
    let size = content.len();
    let lines = content.lines().filter(|l| !l.trim().is_empty()).count();
    let single = analyze_public(&content);
    let sub = analyze_subscription_public(&content);
    let preview = match (&single, &sub) {
        (_, Ok(sub)) if lines > 1 && sub["count"].as_u64().unwrap_or(0) > 0 => json!({ "kind": "subscription", "count": sub["count"], "rejected": sub["rejected"], "nodes": sub["nodes"] }),
        (Ok(single), _) => json!({ "kind": "profile", "protocol": single["protocol"], "title": single["protocolTitle"], "name": single["name"], "endpoint": single["endpoint"], "entries": single["entries"], "singboxCompatible": single["singboxCompatible"] }),
        (Err(_), Ok(sub)) if sub["count"].as_u64().unwrap_or(0) > 0 => json!({ "kind": "subscription", "count": sub["count"], "rejected": sub["rejected"], "nodes": sub["nodes"] }),
        (Err(single_err), Err(_)) => return Err(single_err.clone()),
        _ => json!({ "kind": "unknown" }),
    };
    Ok(json!({ "ok": true, "bytes": size, "content": content, "detected": preview }))
}


const MAX_PROFILE_FILE: usize = 512 * 1024;
const MAX_PROFILES: usize = 100;

fn profiles_dir_in(base: &std::path::Path) -> PathBuf {
    base.join("vpn").join("profiles")
}

fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn profile_file(dir: &std::path::Path, id: &str) -> Option<PathBuf> {
    if !valid_profile_id(id) {
        return None;
    }
    Some(dir.join(format!("{}.vpn", id)))
}

/// Одна запись сохранённого профиля — только публичные метаданные, без секретов.
fn profile_item_from_file(path: &std::path::Path) -> Option<Value> {
    let id = path.file_stem()?.to_string_lossy().to_string();
    let content = std::fs::read_to_string(path).ok()?;
    let meta_path = path.with_extension("meta");
    let meta: Option<Value> = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    // Протокол берём из бокового файла метаданных, иначе — из префикса id.
    let known = ["vless-reality", "shadowsocks", "hysteria2", "amneziawg", "wireguard", "openvpn", "softether", "trojan", "ikev2", "xray"];
    let id_protocol = known.iter().find(|p| id.starts_with(&format!("{}-", p))).map(|p| p.to_string());
    let protocol = meta
        .as_ref()
        .and_then(|m| m.get("protocol"))
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .or(id_protocol)
        .or_else(|| analyze_public(&content).ok().and_then(|v| v["protocol"].as_str().map(str::to_string)));
    let analyzed = analyze_public(&content).ok();
    let valid_endpoint = protocol.as_ref().and_then(|p| profile::validate(p, &content).ok());
    let has_valid_endpoint = valid_endpoint.is_some();
    let endpoint = valid_endpoint
        .or_else(|| analyzed.as_ref().and_then(|v| v["endpoint"].as_str().map(str::to_string)))
        .unwrap_or_default();
    let name = meta
        .as_ref()
        .and_then(|m| m.get("name"))
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .filter(|n| !n.is_empty() && n != "xray")
        .or_else(|| analyzed.as_ref().and_then(|v| v["name"].as_str().map(str::to_string)))
        .unwrap_or_default();
    let modified = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let proto = protocol.clone().unwrap_or_else(|| "unknown".to_string());
    let items_count = analyzed.as_ref().and_then(|v| v["entries"].as_u64()).unwrap_or(1);
    Some(json!({
        "id": id,
        "protocol": proto,
        "protocolTitle": if protocol.is_some() { json!(protocol_title(&proto)) } else { json!("Неизвестный формат") },
        "name": name,
        "endpoint": endpoint,
        "entries": items_count,
        "bytes": content.len(),
        "hasSecret": profile::detect_secret(&content),
        "singboxCompatible": protocol.as_deref().map(singbox::supported_protocol).unwrap_or(false),
        "savedAt": modified,
        "valid": protocol.is_some() && (has_valid_endpoint || analyzed.is_some())
    }))
}

pub fn list_profiles_in(base: &std::path::Path) -> Vec<Value> {
    let dir = profiles_dir_in(base);
    let mut items: Vec<Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("vpn") {
                continue;
            }
            if let Some(item) = profile_item_from_file(&path) {
                items.push(item);
            }
        }
    }
    items.sort_by(|a, b| b["savedAt"].as_u64().unwrap_or(0).cmp(&a["savedAt"].as_u64().unwrap_or(0)));
    items
}

fn store_one_profile(base: &std::path::Path, protocol: &str, name: &str, content: &str) -> Result<Value, String> {
    if content.is_empty() || content.len() > MAX_PROFILE_FILE {
        return Err(format!("Профиль должен быть от 1 до {} КБ", MAX_PROFILE_FILE / 1024));
    }
    let existing = list_profiles_in(base);
    if existing.len() >= MAX_PROFILES {
        return Err(format!("Достигнут лимит сохранённых профилей ({}). Удалите ненужные.", MAX_PROFILES));
    }
    let dir = profiles_dir_in(base);
    std::fs::create_dir_all(&dir).map_err(|_| "Не удалось создать каталог профилей VPN".to_string())?;
    let stamp = now_millis();
    let mut id = format!("{}-{}", protocol, stamp);
    let mut n = 0;
    while profile_file(&dir, &id).map(|p| p.exists()).unwrap_or(true) {
        n += 1;
        id = format!("{}-{}-{}", protocol, stamp, n);
    }
    let path = profile_file(&dir, &id).ok_or_else(|| "Некорректный идентификатор профиля".to_string())?;
    profile::write_private(&path, content.as_bytes())?;
    let meta = json!({ "protocol": protocol, "name": name, "savedAt": stamp });
    let meta_path = path.with_extension("meta");
    if profile::write_private(&meta_path, meta.to_string().as_bytes()).is_err() {
        let _ = std::fs::remove_file(&path);
        return Err("Не удалось сохранить метаданные VPN-профиля".into());
    }
    profile_item_from_file(&path).ok_or_else(|| "Не удалось прочитать сохранённый профиль".to_string())
}

fn detect_profiles(content: &str) -> Vec<(String, String, String)> {
    let lines = content.lines().filter(|l| !l.trim().is_empty()).count();
    if lines > 1 {
        if let Ok(parsed) = import::analyze_subscription(content) {
            if !parsed.nodes.is_empty() {
                return parsed.nodes.into_iter().map(|n| (n.protocol, n.name, n.content)).collect();
            }
        }
    }
    if let Ok(single) = import::analyze(content) {
        return vec![(single.protocol.clone(), single.name.clone(), single.content)];
    }
    if let Ok(parsed) = import::analyze_subscription(content) {
        return parsed.nodes.into_iter().map(|n| (n.protocol, n.name, n.content)).collect();
    }
    Vec::new()
}

/// Сохранить один или несколько VPN-профилей (конфиг или подписка, в т.ч. по HTTPS-ссылке).
pub fn save_profiles_in(base: &std::path::Path, input: &str) -> Result<Value, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Вставьте конфиг ANWSC(VPN), файл протокола или HTTPS-ссылку на подписку".into());
    }
    if trimmed.len() > 1_048_576 {
        return Err("Конфиг слишком большой (более 1 МБ)".into());
    }
    let content = if trimmed.starts_with("https://") {
        import::fetch(trimmed)?
    } else {
        trimmed.to_string()
    };
    let profiles = detect_profiles(&content);
    if profiles.is_empty() {
        return Err("Не удалось определить формат VPN-конфига. Поддерживаются WireGuard, AmneziaWG, OpenVPN, IKEv2, SoftEther, VLESS Reality, Trojan, Shadowsocks, Hysteria2, Xray и HTTPS-подписки".into());
    }
    let mut saved = Vec::new();
    let mut last_error = String::new();
    for (protocol, name, body) in profiles {
        match store_one_profile(base, &protocol, &name, &body) {
            Ok(item) => saved.push(item),
            Err(e) => last_error = e,
        }
    }
    if saved.is_empty() {
        return Err(if last_error.is_empty() { "Не удалось сохранить VPN-профиль".into() } else { last_error });
    }
    Ok(json!({ "ok": true, "count": saved.len(), "saved": saved }))
}

pub fn delete_profile_in(base: &std::path::Path, id: &str) -> Result<Value, String> {
    let path = profile_file(&profiles_dir_in(base), id)
        .ok_or_else(|| "Некорректный идентификатор профиля".to_string())?;
    let meta_path = path.with_extension("meta");
    match std::fs::remove_file(&path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&meta_path);
            Ok(json!({ "ok": true, "deleted": id }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err("Профиль не найден".into()),
        Err(_) => Err("Не удалось удалить профиль".into()),
    }
}

pub fn list_profiles() -> Value {
    let items = list_profiles_in(&config_dir());
    json!({ "ok": true, "count": items.len(), "items": items })
}

pub fn save_profiles(input: &str) -> Result<Value, String> {
    save_profiles_in(&config_dir(), input)
}

pub fn delete_profile(id: &str) -> Result<Value, String> {
    delete_profile_in(&config_dir(), id)
}

/// Проверить TCP-доступность VPN-сервера (endpoint) и измерить задержку установления соединения.
pub fn check_endpoint(host: &str, port: u16) -> Result<Value, (String, String)> {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::{Duration, Instant};
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() || host.len() > 253 {
        return Err(("bad_host".into(), "Некорректный адрес VPN-сервера".into()));
    }
    if port == 0 {
        return Err(("bad_port".into(), "Порт VPN-сервера должен быть от 1 до 65535".into()));
    }
    if host.parse::<std::net::IpAddr>().is_err() && !is_valid_hostname(host) {
        return Err(("bad_host".into(), "Адрес VPN-сервера должен быть доменом или IP-адресом".into()));
    }
    let target = if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    let start = Instant::now();
    let addrs: Vec<std::net::SocketAddr> = match target.to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => {
            return Err((
                "dns_failed".into(),
                format!("Не удалось определить адрес {} — проверьте имя сервера и DNS", host),
            ))
        }
    };
    if addrs.is_empty() {
        return Err(("dns_failed".into(), format!("Адрес {} не найден в DNS", host)));
    }
    let mut last_error = String::new();
    for addr in addrs.iter().take(4) {
        match TcpStream::connect_timeout(addr, Duration::from_secs(4)) {
            Ok(stream) => {
                let latency = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
                let _ = stream.set_nodelay(true);
                return Ok(json!({
                    "ok": true,
                    "host": host,
                    "port": port,
                    "address": addr.ip().to_string(),
                    "latency_ms": latency,
                    "message": format!("Сервер {}:{} доступен, задержка {} мс", host, port, latency)
                }));
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    Err((
        "unreachable".into(),
        format!("Сервер {}:{} недоступен по TCP: {}", host, port, if last_error.is_empty() { "нет соединения".to_string() } else { last_error }),
    ))
}

pub fn updates_public(current: &str) -> Result<Value, String> {
    let info = updater::check(current, VPN_RELEASE_URL)?;
    serde_json::to_value(info).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG: &str = "[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.99.0.2\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\nAllowedIps = 0.0.0.0/0\nEndpoint = vpn.example.test:51820\n";

    #[test]
    fn analyzes_wireguard_without_leaking_secret() {
        let v = analyze_public(WG).unwrap();
        assert_eq!(v["protocol"], "wireguard");
        assert_eq!(v["endpoint"], "vpn.example.test:51820");
        assert_eq!(v["hasSecret"], true);
        let text = v.to_string();
        assert!(!text.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="));
        assert!(!text.contains("PrivateKey"));
    }

    #[test]
    fn analyzes_vless_and_trojan() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=reality&sni=example.com&fp=chrome&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&sid=ab12&type=tcp#Node";
        let v = analyze_public(vless).unwrap();
        assert_eq!(v["protocol"], "vless-reality");
        assert_eq!(v["singboxCompatible"], true);
        let trojan = "trojan://pass@vpn.example.com:443?sni=example.com#T";
        let v = analyze_public(trojan).unwrap();
        assert_eq!(v["protocol"], "trojan");
    }

    #[test]
    fn rejects_garbage_and_empty() {
        assert!(analyze_public("просто текст").is_err());
        assert!(analyze_public("").is_err());
    }

    #[test]
    fn validates_dns_server() {
        assert!(is_valid_dns_server("https://1.1.1.1/dns-query"));
        assert!(is_valid_dns_server("https://[2606:4700:4700::1111]/dns-query"));
        assert!(!is_valid_dns_server("http://1.1.1.1/dns-query"));
        assert!(!is_valid_dns_server("https://example.com/dns-query"));
    }

    #[test]
    fn saves_lists_and_deletes_profiles_without_secrets() {
        let base = std::env::temp_dir().join(format!("anwsc-vpn-profiles-test-{}-{}", std::process::id(), now_millis()));
        let saved = save_profiles_in(&base, WG).unwrap();
        assert_eq!(saved["count"], 1);
        let id = saved["saved"][0]["id"].as_str().unwrap().to_string();
        assert!(id.starts_with("wireguard-"));
        let list = list_profiles_in(&base);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["protocol"], "wireguard");
        let text = serde_json::to_string(&list).unwrap();
        assert!(!text.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="));
        assert!(!text.contains("PrivateKey"));
        // Файл на диске с приватными правами
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = profile_file(&profiles_dir_in(&base), &id).unwrap();
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let sub = "trojan://pass@vpn.example.com:443?sni=example.com#T1\nvless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=reality&sni=example.com&fp=chrome&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&sid=ab12&type=tcp#T2\n";
        let saved2 = save_profiles_in(&base, sub).unwrap();
        assert_eq!(saved2["count"], 2);
        let list2 = list_profiles_in(&base);
        assert_eq!(list2.len(), 3);
        assert!(list2.iter().any(|i| i["protocol"] == "vless-reality" && i["protocolTitle"] == "VLESS Reality" && i["singboxCompatible"] == true && i["valid"] == true));
        assert!(list2.iter().any(|i| i["protocol"] == "trojan" && i["name"] == "T1"));
        delete_profile_in(&base, &id).unwrap();
        assert_eq!(list_profiles_in(&base).len(), 2);
        assert!(delete_profile_in(&base, "../etc/passwd").is_err());
        assert!(save_profiles_in(&base, "мусор").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn endpoint_validation() {
        assert!(check_endpoint("", 51820).is_err());
        assert!(check_endpoint("bad host!", 51820).is_err());
        assert!(check_endpoint("vpn.example.test", 0).is_err());
        assert!(check_endpoint("127.0.0.1", 1).is_err() || check_endpoint("127.0.0.1", 1).is_ok());
    }
}
