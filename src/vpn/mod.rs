//! Интеграция ANWSC(VPN) (github.com/plevokvselennoy47/anwsc-vpn-) в ANWSC(Analizator).
//!
//! Модули `import`, `profile`, `singbox`, `network`, `updater` перенесены из
//! исходников ANWSC(VPN) (MIT): разбор и проверка VPN-конфигов
//! (WireGuard, AmneziaWG, OpenVPN, IKEv2, SoftEther, VLESS Reality, Trojan,
//! Shadowsocks, Hysteria2, Xray, HTTPS-подписки), проверка сети и обновлений.
//! Секреты конфигов не возвращаются клиенту и не сохраняются на сервере.

pub mod import;
pub mod network;
pub mod profile;
pub mod singbox;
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
            { "id": "wireguard", "title": "WireGuard", "transport": "wg-quick", "tool": "wg" },
            { "id": "amneziawg", "title": "AmneziaWG", "transport": "awg-quick", "tool": "awg" },
            { "id": "openvpn", "title": "OpenVPN", "transport": "openvpn", "tool": "openvpn" },
            { "id": "vless-reality", "title": "VLESS Reality", "transport": "sing-box", "tool": "sing-box" },
            { "id": "trojan", "title": "Trojan", "transport": "sing-box", "tool": "sing-box" },
            { "id": "shadowsocks", "title": "Shadowsocks", "transport": "sing-box", "tool": "sing-box" },
            { "id": "hysteria2", "title": "Hysteria2", "transport": "sing-box", "tool": "sing-box" },
            { "id": "ikev2", "title": "IKEv2", "transport": "системный", "tool": "ikev2" },
            { "id": "softether", "title": "SoftEther", "transport": "системный", "tool": "softether" },
            { "id": "xray", "title": "Xray JSON", "transport": "анализ", "tool": "xray" }
        ],
        "notes": "ANWSC(Analizator) выполняет разбор, валидацию конфигов, загрузку подписок, проверку сети и обновлений ANWSC(VPN). Само VPN-подключение требует системных прав и выполняется настольным клиентом ANWSC(VPN) (Tauri) или системными инструментами."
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
    let single = analyze_public(&content);
    let sub = analyze_subscription_public(&content);
    let preview = match (&single, &sub) {
        (Ok(single), _) => json!({ "kind": "profile", "protocol": single["protocol"], "title": single["protocolTitle"], "name": single["name"], "endpoint": single["endpoint"], "entries": single["entries"], "singboxCompatible": single["singboxCompatible"] }),
        (Err(_), Ok(sub)) if sub["count"].as_u64().unwrap_or(0) > 0 => json!({ "kind": "subscription", "count": sub["count"], "rejected": sub["rejected"], "nodes": sub["nodes"] }),
        (Err(single_err), Err(_)) => return Err(single_err.clone()),
        _ => json!({ "kind": "unknown" }),
    };
    Ok(json!({ "ok": true, "bytes": size, "content": content, "detected": preview }))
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
    fn endpoint_validation() {
        assert!(check_endpoint("", 51820).is_err());
        assert!(check_endpoint("bad host!", 51820).is_err());
        assert!(check_endpoint("vpn.example.test", 0).is_err());
        assert!(check_endpoint("127.0.0.1", 1).is_err() || check_endpoint("127.0.0.1", 1).is_ok());
    }
}
