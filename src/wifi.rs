use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header;
use hyper::{Response, StatusCode};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_WORDLIST: &str = include_str!("../web/wordlists/default.txt");
const MAX_PCAP_B64: usize = 4 * 1024 * 1024;

fn json_body(body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn json_error(code: &str) -> Response<Full<Bytes>> {
    json_body(format!("{{\"error\":\"{}\"}}", code))
}

fn which(tool: &str) -> Option<String> {
    if tool.contains('/') {
        return if Path::new(tool).is_file() { Some(tool.to_string()) } else { None };
    }
    let paths = std::env::var("PATH").unwrap_or_default();
    for dir in paths.split(':') {
        if dir.is_empty() {
            continue;
        }
        let p = Path::new(dir).join(tool);
        if p.is_file() {
            return Some(p.to_string_lossy().to_string());
        }
    }
    None
}

fn tool_version(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let first = text.lines().find(|l| !l.trim().is_empty())?.trim().to_string();
    Some(first.chars().take(80).collect())
}

fn read_caps() -> (bool, bool, bool) {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut caps: u64 = 0;
    let mut uid: u32 = 0;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("CapEff:") {
            caps = u64::from_str_radix(v.trim(), 16).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
        }
    }
    (
        uid == 0,
        caps & (1 << 13) != 0, // CAP_NET_RAW
        caps & (1 << 12) != 0, // CAP_NET_ADMIN
    )
}

fn wireless_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if e.path().join("wireless").exists() || e.path().join("phy80211").exists() {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

fn status_json() -> Value {
    let (root, cap_raw, cap_admin) = read_caps();
    let ifaces = wireless_interfaces();
    let aircrack = which("aircrack-ng").map(|p| (p, tool_version("aircrack-ng", &["--help"])));
    let wifit3_bin = which("wifit3").or_else(|| {
        ["wifi/venv/bin/wifit3", "../wifi/venv/bin/wifit3", "wifi/wifit3/.venv/bin/wifit3"]
            .iter()
            .find(|p| Path::new(p).is_file())
            .map(|p| p.to_string())
    });
    let wifit3_repo = Path::new("wifi/wifit3/src/wifit3").is_dir()
        || Path::new("../wifi/wifit3/src/wifit3").is_dir()
        || which("wifit3").is_some();
    let tools = json!({
        "aircrack_ng": aircrack.as_ref().map(|(p, v)| json!({"path": p, "version": v})),
        "airmon_ng": which("airmon-ng"),
        "airodump_ng": which("airodump-ng"),
        "aireplay_ng": which("aireplay-ng"),
        "hashcat": which("hashcat"),
        "hcxdumptool": which("hcxdumptool"),
        "hcxpcapngtool": which("hcxpcapngtool"),
        "wifit3": wifit3_bin,
        "wifit3_repo": wifit3_repo,
        "python3": which("python3").map(|p| (p, tool_version("python3", &["--version"]))),
    });
    let can_crack = aircrack.is_some();
    let can_capture = root && cap_raw && cap_admin && !ifaces.is_empty();
    let note = if can_capture {
        "Можно запускать wifit3 и aircrack-ng: есть root, CAP_NET_RAW/CAP_NET_ADMIN и Wi-Fi адаптер."
    } else if can_crack {
        "aircrack-ng доступен для офлайн-проверки захваченных .pcap; для перехвата нужны root, CAP_NET_RAW/CAP_NET_ADMIN и Wi-Fi адаптер (в этом окружении их нет)."
    } else {
        "aircrack-ng не установлен. Офлайн-проверка PMKID/handshake работает прямо в браузере (WebCrypto)."
    };
    json!({
        "ok": true,
        "root": root,
        "cap_net_raw": cap_raw,
        "cap_net_admin": cap_admin,
        "wireless_interfaces": ifaces,
        "can_crack": can_crack,
        "can_capture": can_capture,
        "tools": tools,
        "note": note,
    })
}

pub async fn handle_status() -> Response<Full<Bytes>> {
    match tokio::task::spawn_blocking(status_json).await {
        Ok(v) => json_body(v.to_string()),
        Err(_) => json_error("internal"),
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn run_aircrack(dir: &Path, pcap_path: &Path, words_path: &Path, bssid: Option<&str>) -> Value {
    let mut cmd = Command::new("aircrack-ng");
    cmd.current_dir(dir).arg("-w").arg(words_path).arg("-q");
    if let Some(b) = bssid {
        cmd.arg("-b").arg(b);
    }
    cmd.arg(pcap_path);
    let Ok(out) = cmd.output() else {
        return json!({"error": "not_installed"});
    };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut key = String::new();
    for line in text.lines() {
        if let Some(i) = line.find("KEY FOUND!") {
            let rest = &line[i + "KEY FOUND!".len()..];
            if let (Some(a), Some(b)) = (rest.find('['), rest.rfind(']')) {
                if b > a {
                    key = rest[a + 1..b].trim().to_string();
                    break;
                }
            }
        }
    }
    if !key.is_empty() {
        return json!({"ok": true, "key": key, "engine": "aircrack-ng"});
    }
    if text.contains("Passphrase not in dictionary") || text.contains("KEY NOT FOUND") {
        return json!({"error": "not_found", "engine": "aircrack-ng"});
    }
    if text.contains("Please specify an ESSID or BSSID") {
        return json!({"error": "need_bssid", "engine": "aircrack-ng"});
    }
    if text.contains("No networks found") || text.contains("No valid WPA handshakes found") || text.contains("no valid WPA handshake") {
        return json!({"error": "no_handshake", "engine": "aircrack-ng", "detail": text.lines().rev().take(3).collect::<Vec<_>>().join(" | ")});
    }
    json!({"error": "crack_failed", "engine": "aircrack-ng", "detail": text.chars().rev().take(300).collect::<String>().chars().rev().collect::<String>()})
}

pub async fn handle_crack(body: Incoming, same_origin: bool) -> Response<Full<Bytes>> {
    if !same_origin {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"forbidden")))
            .expect("response");
    }
    let Ok(collected) = Limited::new(body, MAX_PCAP_B64 + 256 * 1024).collect().await else {
        return json_error("bad_request");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
        return json_error("bad_request");
    };
    let Some(pcap_b64) = v.get("pcap").and_then(|p| p.as_str()) else {
        return json_error("bad_pcap");
    };
    let Some(pcap) = b64_decode(pcap_b64) else {
        return json_error("bad_pcap");
    };
    if pcap.len() < 24 || pcap.len() > 3 * 1024 * 1024 {
        return json_error("bad_pcap");
    }
    let magic = u32::from_le_bytes([pcap[0], pcap[1], pcap[2], pcap[3]]);
    if magic != 0xa1b2c3d4 && magic != 0xd4c3b2a1 && magic != 0xa1b23c4d && magic != 0x4d3cb2a1 {
        return json_error("bad_pcap");
    }
    let bssid = v
        .get("bssid")
        .and_then(|b| b.as_str())
        .map(|b| b.trim().to_ascii_uppercase())
        .filter(|b| b.len() == 17 && b.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
    let extra = v.get("extra_words").and_then(|w| w.as_str()).unwrap_or("");
    let mut words = String::from(DEFAULT_WORDLIST);
    if !extra.trim().is_empty() {
        words.push('\n');
        words.push_str(extra);
        words.push('\n');
    }

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("anwsc-wifi-{}-{}", std::process::id(), stamp));
    if fs::create_dir_all(&dir).is_err() {
        return json_error("internal");
    }
    let pcap_path = dir.join("capture.pcap");
    let words_path = dir.join("words.txt");
    if fs::write(&pcap_path, &pcap).is_err() || fs::write(&words_path, words.as_bytes()).is_err() {
        let _ = fs::remove_dir_all(&dir);
        return json_error("internal");
    }

    let dir2 = dir.clone();
    let pcap2 = pcap_path.clone();
    let words2 = words_path.clone();
    let bssid_owned = bssid.clone();
    let fut = tokio::task::spawn_blocking(move || run_aircrack(&dir2, &pcap2, &words2, bssid_owned.as_deref()));
    let res = match tokio::time::timeout(Duration::from_secs(75), fut).await {
        Ok(Ok(v)) => v,
        Ok(Err(_)) => json!({"error": "internal"}),
        Err(_) => json!({"error": "timeout"}),
    };
    let _ = fs::remove_dir_all(&dir);
    json_body(res.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        let data = b"hello world";
        let encoded = "aGVsbG8gd29ybGQ=";
        assert_eq!(b64_decode(encoded).unwrap(), data);
        assert!(b64_decode("!!!").is_none());
    }
}
