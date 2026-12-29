use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::json;
use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio::sync::Mutex;
use url::Url;

mod ai;
mod outage;
mod speedtest;
mod vuln;
mod vpn;
mod wifi;

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

const MAX_REQ_BODY: usize = 1024 * 1024;
const MAX_UPSTREAM_BODY: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_TIMEOUT: Duration = Duration::from_secs(40);

type BoxError = Box<dyn Error + Send + Sync>;

struct State {
    tls: TlsConnector,
    probe_tls: TlsConnector,
    cve_cache: Mutex<HashMap<String, (Instant, String)>>,
    outage_cache: Mutex<HashMap<String, (Instant, String)>>,
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn plain(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .expect("response")
}

fn json_body(body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn json_error(code: &str) -> Response<Full<Bytes>> {
    json_body(format!("{{\"error\":\"{}\"}}", code))
}

fn host_allowed(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "check-host.net"
        || h.ends_with(".check-host.net")
        || h == "speedtest-ru.ru"
        || h.ends_with(".speedtest-ru.ru")
        || h == "detector404.ru"
        || h.ends_with(".detector404.ru")
        || h == "downdetector.com"
        || h.ends_with(".downdetector.com")
        || h == "2ip.io"
        || h.ends_with(".2ip.io")
        || h == "virustotal.com"
        || h.ends_with(".virustotal.com")
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if k == name {
            return Some(v.into_owned());
        }
    }
    None
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false)
}

fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    inm.trim() == "*" || inm.split(',').any(|t| t.trim() == etag)
}

fn find_asset(path: &str) -> Option<&'static Asset> {
    let clean = path.trim_start_matches('/');
    let key = if clean.is_empty() { "index.html" } else { clean };
    ASSETS.iter().find(|a| a.path == key)
}

fn serve_static(method: &Method, path: &str, headers: &HeaderMap) -> Response<Full<Bytes>> {
    if *method != Method::GET && *method != Method::HEAD {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let Some(asset) = find_asset(path) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };
    if etag_matches(headers, asset.etag) {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, asset.etag)
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::VARY, "Accept-Encoding")
            .body(Full::new(Bytes::new()))
            .expect("response");
    }
    let use_gz = !asset.gz.is_empty() && accepts_gzip(headers);
    let (body, len) = if use_gz {
        (Bytes::from_static(asset.gz), asset.gz.len())
    } else {
        (Bytes::from_static(asset.raw), asset.raw.len())
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, asset.etag)
        .header(header::VARY, "Accept-Encoding")
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_LENGTH, len);
    if use_gz {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }
    let out_body = if *method == Method::HEAD {
        Bytes::new()
    } else {
        body
    };
    builder.body(Full::new(out_body)).expect("response")
}

async fn proxy_upstream(
    state: &State,
    host: String,
    port: u16,
    path_and_query: String,
    method: Method,
    content_type: Option<String>,
    body: Bytes,
    extra_headers: Vec<(&'static str, String)>,
) -> Result<(StatusCode, Option<String>, Bytes), BoxError> {
    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    let mut rb = Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .header(header::HOST, host_header)
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::USER_AGENT, "NetTools Rust/2.0");
    if method == Method::POST {
        rb = rb.header(
            header::CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        );
    }
    let mut up_req = rb.body(Full::new(body))?;
    for (k, v) in extra_headers {
        if let (Ok(name), Ok(val)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            header::HeaderValue::from_str(&v),
        ) {
            up_req.headers_mut().insert(name, val);
        }
    }

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "connect timeout")??;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(host)?;
    let tls = state.tls.connect(server_name, tcp).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(up_req).await?;
    let (parts, up_body) = resp.into_parts();
    let bytes = Limited::new(up_body, MAX_UPSTREAM_BODY)
        .collect()
        .await?
        .to_bytes();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    Ok((parts.status, content_type, bytes))
}

// Обычный HTTP (без TLS) — только для локальных AI-серверов (Ollama, LM Studio).
pub async fn proxy_upstream_http(
    host: String,
    port: u16,
    path_and_query: String,
    method: Method,
    content_type: Option<String>,
    body: Bytes,
    extra_headers: Vec<(&'static str, String)>,
) -> Result<(StatusCode, Option<String>, Bytes), BoxError> {
    let host_header = format!("{}:{}", host, port);
    let mut rb = Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .header(header::HOST, host_header)
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::USER_AGENT, "NetTools Rust/2.0");
    if method == Method::POST {
        rb = rb.header(
            header::CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        );
    }
    let mut up_req = rb.body(Full::new(body))?;
    for (k, v) in extra_headers {
        if let (Ok(name), Ok(val)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            header::HeaderValue::from_str(&v),
        ) {
            up_req.headers_mut().insert(name, val);
        }
    }
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "connect timeout")??;
    let _ = tcp.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(up_req).await?;
    let (parts, up_body) = resp.into_parts();
    let bytes = Limited::new(up_body, MAX_UPSTREAM_BODY)
        .collect()
        .await?
        .to_bytes();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    Ok((parts.status, content_type, bytes))
}

async fn handle_proxy(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Incoming,
    state: &State,
) -> Response<Full<Bytes>> {
    let Some(target) = query_param(uri.query().unwrap_or(""), "url") else {
        return json_error("bad_url");
    };
    let Ok(parsed) = Url::parse(&target) else {
        return json_error("bad_url");
    };
    if parsed.scheme() != "https" {
        return json_error("host_not_allowed");
    }
    let Some(host) = parsed.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) else {
        return json_error("bad_url");
    };
    if !host_allowed(&host) {
        return json_error("host_not_allowed");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);

    let up_method = if method == Method::POST {
        Method::POST
    } else {
        Method::GET
    };
    let body_bytes = if up_method == Method::POST {
        match Limited::new(body, MAX_REQ_BODY).collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => Bytes::new(),
        }
    } else {
        Bytes::new()
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };

    let mut extra: Vec<(&'static str, String)> = Vec::new();
    if let Some(key) = headers.get("x-apikey").and_then(|v| v.to_str().ok()) {
        let k = key.trim();
        if !k.is_empty() && k.len() <= 400 && k.chars().all(|c| c.is_ascii_graphic()) {
            extra.push(("x-apikey", k.to_string()));
        }
    }
    let fut = proxy_upstream(
        state,
        host,
        port,
        path_and_query,
        up_method,
        content_type,
        body_bytes,
        extra,
    );
    match tokio::time::timeout(PROXY_TIMEOUT, fut).await {
        Ok(Ok((_status, ctype, bytes))) => Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                ctype.unwrap_or_else(|| "application/json; charset=utf-8".to_string()),
            )
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(bytes))
            .expect("response"),
        _ => json_error("network"),
    }
}

const MAX_SCAN_PORTS: usize = 1500;
const SCAN_CONCURRENCY: usize = 128;
const PORT_TIMEOUT: Duration = Duration::from_millis(1200);

fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        119 => "nntp",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 | 162 => "snmp",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        514 => "syslog",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        2049 => "nfs",
        2181 => "zookeeper",
        2375 | 2376 => "docker",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "rdp",
        4443 => "https-alt",
        4567 => "http-alt",
        5000 => "http-alt",
        5060 | 5061 => "sip",
        5353 => "mdns",
        5432 => "postgres",
        5672 => "amqp",
        5900 => "vnc",
        5984 => "couchdb",
        6379 => "redis",
        6443 => "kubernetes",
        7001 => "http-alt",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-proxy",
        8081 => "http-alt",
        8086 => "influxdb",
        8443 => "https-alt",
        8883 => "mqtt-tls",
        8888 => "http-alt",
        9000 => "http-alt",
        9042 => "cassandra",
        9090 => "prometheus",
        9092 => "kafka",
        9200 | 9300 => "elasticsearch",
        9418 => "git",
        9443 => "https-alt",
        10000 => "webmin",
        11211 => "memcached",
        15672 => "rabbitmq",
        27017 => "mongodb",
        50051 => "grpc",
        _ => "",
    }
}

fn is_http_plain(port: u16) -> bool {
    matches!(
        port,
        80 | 3000 | 5000 | 5001 | 7001 | 8000 | 8008 | 8080 | 8081 | 8161 | 8888 | 9000 | 9090 | 2375 | 9200
    )
}

fn is_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 853 | 990 | 993 | 995 | 8443 | 8883 | 9443 | 4443 | 5061 | 2376
    )
}

fn clean_banner(buf: &[u8]) -> String {
    let raw: String = buf
        .iter()
        .take(512)
        .map(|&b| {
            if b == b'\r' || b == b'\n' || b == b'\t' {
                ' '
            } else if (32..=126).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    raw.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect()
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_http(buf: &[u8], tls: bool) -> Option<(String, serde_json::Value, String)> {
    if !buf.starts_with(b"HTTP/") {
        return None;
    }
    let (head, body) = match find_subslice(buf, b"\r\n\r\n") {
        Some(i) => (&buf[..i], &buf[i + 4..]),
        None => (buf, &b""[..]),
    };
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("").trim();
    let status: u64 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut server = String::new();
    let mut powered = String::new();
    let mut location = String::new();
    let (mut hsts, mut csp, mut xfo, mut xcto) = (false, false, false, false);
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "server" => server = v.chars().take(120).collect(),
            "x-powered-by" => powered = v.chars().take(80).collect(),
            "strict-transport-security" => hsts = true,
            "content-security-policy" | "content-security-policy-report-only" => csp = true,
            "x-frame-options" => xfo = true,
            "x-content-type-options" => {
                if v.to_ascii_lowercase().contains("nosniff") {
                    xcto = true;
                }
            }
            "location" => location = v.chars().take(120).collect(),
            _ => {}
        }
    }
    let mut parts: Vec<String> = vec![status_line.chars().take(60).collect()];
    if !server.is_empty() {
        parts.push(format!("Server: {}", server));
    }
    if !powered.is_empty() {
        parts.push(format!("X-Powered-By: {}", powered));
    }
    if !location.is_empty() {
        parts.push(format!("Location: {}", location));
    }
    let banner = parts.join(" · ");
    let web = json!({
        "status": status,
        "server": server,
        "powered": powered,
        "hsts": hsts,
        "csp": csp,
        "xfo": xfo,
        "xcto": xcto,
        "tls": tls,
    });
    let body_snip: String = String::from_utf8_lossy(body).chars().take(4096).collect();
    Some((banner, web, body_snip))
}

fn parse_cert(der: &[u8]) -> Option<serde_json::Value> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let not_after = cert.validity().not_after.timestamp();
    let subject = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string();
    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string();
    let self_signed = !subject.is_empty() && subject == issuer;
    Some(json!({
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after,
        "days_left": not_after - now,
        "self_signed": self_signed,
    }))
}

async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str) -> Vec<u8> {
    let req = format!(
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: ANWSC(A)/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match tokio::time::timeout(Duration::from_millis(1100), stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= 8192 {
                    break;
                }
            }
        }
    }
    out
}

async fn scan_one(ip: IpAddr, port: u16, host: String, probe_tls: TlsConnector) -> serde_json::Value {
    let sa = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    match tokio::time::timeout(PORT_TIMEOUT, TcpStream::connect(sa)).await {
        Ok(Ok(mut stream)) => {
            let ms = t0.elapsed().as_millis();
            let _ = stream.set_nodelay(true);
            let mut banner = String::new();
            let mut web: Option<serde_json::Value> = None;
            let mut tls_info: Option<serde_json::Value> = None;
            let mut probe: Option<serde_json::Value> = None;

            if is_http_plain(port) {
                let raw = http_exchange(&mut stream, &host).await;
                if let Some((b, w, body)) = parse_http(&raw, false) {
                    banner = b;
                    if port == 2375 {
                        if let Ok(j) = serde_json::from_str::<serde_json::Value>(&body) {
                            if let Some(v) = j.get("Version").and_then(|x| x.as_str()) {
                                probe = Some(json!({"ok": true, "info": format!("Docker Engine {}", v)}));
                            }
                        }
                    } else if port == 9200 {
                        if let Ok(j) = serde_json::from_str::<serde_json::Value>(&body) {
                            let ver = j.pointer("/version/number").and_then(|x| x.as_str()).unwrap_or("");
                            if !ver.is_empty() {
                                let name = j.get("name").and_then(|x| x.as_str()).unwrap_or("");
                                probe = Some(json!({"ok": true, "info": format!("Elasticsearch {} {}", ver, name).trim().to_string()}));
                            }
                        }
                    }
                    web = Some(w);
                } else if !raw.is_empty() {
                    banner = clean_banner(&raw);
                }
            } else if port == 6379 || port == 11211 {
                let cmd: &[u8] = if port == 6379 { b"*1\r\n$4\r\nPING\r\n" } else { b"version\r\n" };
                let _ = stream.write_all(cmd).await;
                let mut buf = vec![0u8; 1024];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(750), stream.read(&mut buf)).await {
                    if n > 0 {
                        let raw = &buf[..n];
                        if raw.starts_with(b"HTTP/") {
                            if let Some((b, w, _)) = parse_http(raw, false) {
                                banner = b;
                                web = Some(w);
                            }
                        } else {
                            banner = clean_banner(raw);
                            let s = String::from_utf8_lossy(raw);
                            if port == 6379 && s.starts_with('+') && s.to_ascii_uppercase().contains("PONG") {
                                probe = Some(json!({"ok": true, "info": "PING -> +PONG (без пароля)"}));
                            } else if port == 11211 && s.starts_with("VERSION ") {
                                probe = Some(json!({"ok": true, "info": s.trim().chars().take(80).collect::<String>()}));
                            } else if s.contains("NOAUTH") {
                                probe = Some(json!({"ok": false, "info": "NOAUTH (требуется пароль)"}));
                            }
                        }
                    }
                }
            } else if is_tls_port(port) {
                drop(stream);
                let tls_res = tokio::time::timeout(Duration::from_millis(2500), async {
                    let tcp = TcpStream::connect(sa).await?;
                    let _ = tcp.set_nodelay(true);
                    let name = ServerName::try_from(host.clone())
                        .unwrap_or_else(|_| ServerName::try_from("localhost").expect("static name"));
                    let tls = probe_tls.connect(name, tcp).await?;
                    Ok::<_, BoxError>(tls)
                })
                .await;
                match tls_res {
                    Ok(Ok(mut tls)) => {
                        let proto;
                        let mut cert_json: Option<serde_json::Value> = None;
                        {
                            let (_, conn) = tls.get_ref();
                            proto = match conn.protocol_version() {
                                Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
                                Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
                                _ => "",
                            };
                            if let Some(certs) = conn.peer_certificates() {
                                if let Some(leaf) = certs.first() {
                                    cert_json = parse_cert(leaf);
                                }
                            }
                        }
                        let mut t = json!({"protocol": proto});
                        if let Some(c) = cert_json {
                            if let (Some(t_obj), Some(c_obj)) = (t.as_object_mut(), c.as_object()) {
                                for (k, v) in c_obj {
                                    if k != "not_after" {
                                        t_obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                        tls_info = Some(t);
                        let raw = http_exchange(&mut tls, &host).await;
                        if let Some((b, w, _)) = parse_http(&raw, true) {
                            banner = b;
                            web = Some(w);
                        } else if !raw.is_empty() {
                            banner = clean_banner(&raw);
                        }
                    }
                    _ => {
                        tls_info = Some(json!({"protocol": "", "handshake_failed": true}));
                    }
                }
            } else {
                let mut buf = vec![0u8; 512];
                let mut got = 0usize;
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await
                {
                    got = n;
                }
                if got > 0 {
                    if buf[..got].starts_with(b"HTTP/") {
                        if let Some((b, w, _)) = parse_http(&buf[..got], false) {
                            banner = b;
                            web = Some(w);
                        } else {
                            banner = clean_banner(&buf[..got]);
                        }
                    } else {
                        banner = clean_banner(&buf[..got]);
                    }
                } else {
                    let raw = http_exchange(&mut stream, &host).await;
                    if let Some((b, w, _)) = parse_http(&raw, false) {
                        banner = b;
                        web = Some(w);
                    } else if !raw.is_empty() {
                        banner = clean_banner(&raw);
                    }
                }
            }

            let mut svc = service_name(port).to_string();
            if svc.is_empty() && banner.starts_with("HTTP/") {
                svc = "http".to_string();
            }
            let mut obj = json!({"port": port, "state": "open", "ms": ms, "service": svc, "banner": banner});
            if let Some(w) = web {
                obj["web"] = w;
            }
            if let Some(t) = tls_info {
                obj["tls"] = t;
            }
            if let Some(p) = probe {
                obj["probe"] = p;
            }
            obj
        }
        Ok(Err(e)) => {
            let state = if e.kind() == std::io::ErrorKind::ConnectionRefused {
                "closed"
            } else {
                "filtered"
            };
            json!({"port": port, "state": state, "ms": t0.elapsed().as_millis(), "service": service_name(port)})
        }
        Err(_) => json!({"port": port, "state": "filtered", "ms": PORT_TIMEOUT.as_millis(), "service": service_name(port)}),
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 300 {
        return None;
    }
    let candidate = if s.contains("://") {
        Url::parse(s).ok().and_then(|u| u.host_str().map(|h| h.to_string()))?
    } else {
        let cut = s.split(['/', '?', '#']).next().unwrap_or(s);
        let cut = cut.rsplit('@').next().unwrap_or(cut);
        if cut.starts_with('[') {
            cut.trim_start_matches('[').trim_end_matches(']').to_string()
        } else if cut.matches(':').count() == 1 {
            let (h, p) = cut.split_once(':').unwrap();
            if p.chars().all(|c| c.is_ascii_digit()) {
                h.to_string()
            } else {
                cut.to_string()
            }
        } else {
            cut.to_string()
        }
    };
    let h = candidate.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    if !h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ':')
    {
        return None;
    }
    Some(h)
}

async fn resolve_host(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let res = tokio::time::timeout(Duration::from_secs(6), tokio::net::lookup_host((host, 0))).await;
    let mut v4: Vec<IpAddr> = Vec::new();
    let mut v6: Vec<IpAddr> = Vec::new();
    if let Ok(Ok(it)) = res {
        for sa in it {
            let ip = sa.ip();
            if ip.is_ipv4() {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            } else if !v6.contains(&ip) {
                v6.push(ip);
            }
        }
    }
    v4.extend(v6);
    v4.truncate(4);
    v4
}

fn origin_authority_allowed(headers: &HeaderMap) -> Option<String> {
    let o = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())?.trim().to_string();
    if o == "null" {
        return Some(o);
    }
    let ou = Url::parse(&o).ok()?;
    if matches!(ou.host_str(), Some("localhost") | Some("127.0.0.1")) {
        return Some(o);
    }
    // Same-origin requests from a LAN address (http://192.168.x.x:PORT) must also work:
    // compare the Origin authority with the Host header of this request.
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok())?.trim();
    if host.is_empty() {
        return None;
    }
    let hu = Url::parse(&format!("{}://{}", ou.scheme(), host)).ok()?;
    if ou.host_str() == hu.host_str() && ou.port_or_known_default() == hu.port_or_known_default() {
        return Some(o);
    }
    None
}

fn same_origin_only(headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(_) => origin_authority_allowed(headers).is_some(),
    }
}

fn cors_preflight(headers: &HeaderMap) -> Response<Full<Bytes>> {
    let Some(origin) = origin_authority_allowed(headers) else {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"forbidden")))
            .expect("response");
    };
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin)
        .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS")
        .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "content-type, x-apikey")
        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
        .header("vary", "Origin")
        .body(Full::new(Bytes::new()))
        .expect("response")
}

async fn handle_resolve(uri: Uri) -> Response<Full<Bytes>> {
    let Some(host) = query_param(uri.query().unwrap_or(""), "host").and_then(|h| normalize_host(&h)) else {
        return json_error("bad_host");
    };
    let t0 = Instant::now();
    let ips = resolve_host(&host).await;
    if ips.is_empty() {
        return json_body(json!({"error": "dns_failed", "host": host}).to_string());
    }
    json_body(
        json!({
            "host": host,
            "ips": ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            "dns_ms": t0.elapsed().as_millis(),
        })
        .to_string(),
    )
}

async fn handle_scan(body: Incoming, headers: &HeaderMap, state: &State) -> Response<Full<Bytes>> {
    if !same_origin_only(headers) {
        return plain(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(collected) = Limited::new(body, 64 * 1024).collect().await else {
        return json_error("bad_request");
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
        return json_error("bad_request");
    };
    let Some(host) = v.get("host").and_then(|h| h.as_str()).and_then(normalize_host) else {
        return json_error("bad_host");
    };
    let mut ports: Vec<u16> = v
        .get("ports")
        .and_then(|p| p.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_u64())
                .filter(|n| (1..=65535).contains(n))
                .map(|n| n as u16)
                .collect()
        })
        .unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return json_error("bad_ports");
    }
    if ports.len() > MAX_SCAN_PORTS {
        return json_error("too_many_ports");
    }

    let t0 = Instant::now();
    let ips = resolve_host(&host).await;
    let dns_ms = t0.elapsed().as_millis();
    let Some(&primary) = ips.first() else {
        return json_body(json!({"error": "dns_failed", "host": host}).to_string());
    };

    let mut set: JoinSet<serde_json::Value> = JoinSet::new();
    let mut it = ports.into_iter();
    let mut results: Vec<serde_json::Value> = Vec::new();
    let scan_fut = async {
        loop {
            while set.len() < SCAN_CONCURRENCY {
                match it.next() {
                    Some(p) => {
                        set.spawn(scan_one(primary, p, host.clone(), state.probe_tls.clone()));
                    }
                    None => break,
                }
            }
            match set.join_next().await {
                Some(Ok(v)) => results.push(v),
                Some(Err(_)) => {}
                None => break,
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(40), scan_fut).await.is_err() {
        return json_body(json!({"error": "scan_timeout", "host": host, "ip": primary.to_string()}).to_string());
    }
    results.sort_by_key(|r| r.get("port").and_then(|p| p.as_u64()).unwrap_or(0));
    let open = results
        .iter()
        .filter(|r| r.get("state").and_then(|s| s.as_str()) == Some("open"))
        .count();
    let vulns = vuln::analyze(&results);
    json_body(
        json!({
            "host": host,
            "ips": ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            "ip": primary.to_string(),
            "dns_ms": dns_ms,
            "scanned": results.len(),
            "open": open,
            "elapsed_ms": t0.elapsed().as_millis(),
            "vulns": vulns,
            "results": results,
        })
        .to_string(),
    )
}

fn url_enc(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

fn cve_src_error(source: &str, detail: &str) -> String {
    format!("{}: {}", source, detail)
}

async fn cve_fetch(
    state: &State,
    label: &str,
    host: &str,
    path: String,
    method: Method,
    body: Bytes,
    headers: Vec<(&'static str, String)>,
) -> (String, Option<Vec<u8>>, Option<String>) {
    let fut = proxy_upstream(state, host.to_string(), 443, path, method, Some("application/json".to_string()), body, headers);
    match tokio::time::timeout(Duration::from_secs(12), fut).await {
        Ok(Ok((status, _ct, bytes))) => {
            if status.is_success() {
                (label.to_string(), Some(bytes.to_vec()), None)
            } else {
                (label.to_string(), None, Some(cve_src_error(label, &format!("сервис вернул ошибку HTTP {}", status.as_u16()))))
            }
        }
        Ok(Err(e)) => (label.to_string(), None, Some(cve_src_error(label, &format!("ошибка соединения: {}", e)))),
        Err(_) => (label.to_string(), None, Some(cve_src_error(label, "сервис не ответил вовремя (таймаут)"))),
    }
}

async fn handle_cve(state: &State, uri: Uri) -> Response<Full<Bytes>> {
    let Some(product) = query_param(uri.query().unwrap_or(""), "product") else {
        return json_body(json!({"error": "bad_product", "message": "не указан продукт для поиска CVE"}).to_string());
    };
    let p = product.trim().to_ascii_lowercase();
    if p.is_empty()
        || p.len() > 60
        || !p.contains('/')
        || !p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return json_body(json!({"error": "bad_product", "message": "некорректный продукт: укажите формат vendor/product латиницей"}).to_string());
    }
    {
        let cache = state.cve_cache.lock().await;
        if let Some((at, body)) = cache.get(&p) {
            if at.elapsed() < Duration::from_secs(3600) {
                return json_body(body.clone());
            }
        }
    }
    let term = {
        let mut parts = p.splitn(2, '/');
        let a = parts.next().unwrap_or("");
        let b = parts.next().unwrap_or("");
        if a == b {
            a.to_string()
        } else {
            format!("{} {}", a, b)
        }
    };
    let enc_term = url_enc(&term);
    let browser_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36".to_string();
    let circl_path = format!("/api/search/{}", p);
    let todays_path = format!("/search.php?q={}&page=1", enc_term);
    let secure_path = format!("/cve/search?q={}", enc_term);
    let cveorg_body = json!({
        "query": term,
        "from": 0,
        "size": 8,
        "sort": {"property": "", "order": ""}
    })
    .to_string();

    let (r1, r2, r3, r4) = tokio::join!(
        cve_fetch(state, "CIRCL/NVD", "cve.circl.lu", circl_path, Method::GET, Bytes::new(), vec![]),
        cve_fetch(
            state,
            "todayscves.com",
            "todayscves.com",
            todays_path,
            Method::GET,
            Bytes::new(),
            vec![
                ("accept", "application/json".to_string()),
                ("user-agent", browser_ua.clone()),
            ],
        ),
        cve_fetch(
            state,
            "secure.com/cve",
            "www.secure.com",
            secure_path,
            Method::GET,
            Bytes::new(),
            vec![
                ("accept", "text/html,application/xhtml+xml".to_string()),
                ("user-agent", browser_ua.clone()),
            ],
        ),
        cve_fetch(
            state,
            "cve.org",
            "www.cve.org",
            "/restapiv1/search".to_string(),
            Method::POST,
            Bytes::from(cveorg_body),
            vec![
                ("accept", "application/json".to_string()),
                ("origin", "https://www.cve.org".to_string()),
                ("referer", "https://www.cve.org/".to_string()),
                ("user-agent", browser_ua.clone()),
            ],
        ),
    );

    let mut lists: Vec<Vec<serde_json::Value>> = Vec::new();
    let mut sources: Vec<serde_json::Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut any_ok = false;
    let parsed: [(&str, Option<Vec<u8>>, Option<String>); 4] = [
        (&r1.0, r1.1, r1.2),
        (&r2.0, r2.1, r2.2),
        (&r3.0, r3.1, r3.2),
        (&r4.0, r4.1, r4.2),
    ];
    for (label, raw, err) in parsed {
        if let Some(msg) = err {
            errors.push(msg);
            sources.push(json!({"name": label, "ok": false, "count": 0}));
            continue;
        }
        let bytes = raw.unwrap_or_default();
        let items = match label {
            "CIRCL/NVD" => vuln::parse_circl(&bytes, 8),
            "todayscves.com" => vuln::parse_todayscves(&bytes, 8),
            "secure.com/cve" => vuln::parse_secure(&String::from_utf8_lossy(&bytes), 8),
            _ => vuln::parse_cveorg(&bytes, 8),
        };
        any_ok = true;
        sources.push(json!({"name": label, "ok": true, "count": items.len()}));
        lists.push(items);
    }
    let items = vuln::merge_sources(lists, 12);
    let mut out = json!({
        "product": p,
        "source": "CIRCL/NVD, todayscves.com, secure.com/cve, cve.org",
        "sources": sources,
        "errors": errors,
        "count": items.len(),
        "items": items,
    });
    if !any_ok {
        out["error"] = json!("all_sources_failed");
        out["message"] = json!(format!("Не удалось получить данные CVE ни из одного источника. {}", errors.join("; ")));
    }
    let body = out.to_string();
    if any_ok {
        state.cve_cache.lock().await.insert(p, (Instant::now(), body.clone()));
    }
    json_body(body)
}


fn vpn_json(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

async fn vpn_blocking(fut: impl std::future::Future<Output = Result<serde_json::Value, (StatusCode, serde_json::Value)>> + Send + 'static) -> Response<Full<Bytes>> {
    match fut.await {
        Ok(v) => vpn_json(StatusCode::OK, v),
        Err((st, v)) => vpn_json(st, v),
    }
}

fn vpn_err(status: StatusCode, code: &str, message: impl Into<String>) -> (StatusCode, serde_json::Value) {
    (status, json!({ "ok": false, "error": code, "message": message.into() }))
}

async fn handle_vpn(method: &Method, path: &str, uri: Uri, body: Incoming, headers: &HeaderMap) -> Response<Full<Bytes>> {
    if path == "/vpn/status" {
        if method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let res = tokio::task::spawn_blocking(vpn::status).await;
        return match res {
            Ok(v) => vpn_json(StatusCode::OK, v),
            Err(_) => vpn_json(StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": "internal", "message": "Не удалось получить статус ANWSC(VPN)" })),
        };
    }
    if path == "/vpn/network-test" {
        if method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let res = tokio::task::spawn_blocking(vpn::network::test_connectivity).await;
        return match res {
            Ok(v) => vpn_json(StatusCode::OK, json!({ "ok": true, "result": v })),
            Err(_) => vpn_json(StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": "internal", "message": "Не удалось выполнить сетевой тест" })),
        };
    }
    if path == "/vpn/updates" {
        if method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let current = query_param(uri.query().unwrap_or(""), "current").unwrap_or_else(|| vpn::VPN_VERSION.to_string());
        let current: String = current.trim().chars().filter(|c| c.is_ascii_digit() || *c == '.').take(20).collect();
        let current = if current.is_empty() { vpn::VPN_VERSION.to_string() } else { current };
        return vpn_blocking(async move {
            match tokio::task::spawn_blocking(move || vpn::updates_public(&current)).await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(msg)) => Err(vpn_err(StatusCode::UNPROCESSABLE_ENTITY, "updates_failed", msg)),
                Err(_) => Err(vpn_err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось проверить обновления ANWSC(VPN)")),
            }
        }).await;
    }
    if path == "/vpn/profiles" {
        if method == Method::GET {
            let res = tokio::task::spawn_blocking(vpn::list_profiles).await;
            return match res {
                Ok(v) => vpn_json(StatusCode::OK, v),
                Err(_) => vpn_json(StatusCode::INTERNAL_SERVER_ERROR, json!({ "ok": false, "error": "internal", "message": "Не удалось получить список VPN-профилей" })),
            };
        }
        if method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if !same_origin_only(headers) {
            return plain(StatusCode::FORBIDDEN, "forbidden");
        }
        let Ok(collected) = Limited::new(body, 2 * 1024 * 1024).collect().await else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Слишком большой запрос: конфиг ограничен 1 МБ" }));
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Некорректный JSON в запросе" }));
        };
        let input = v.get("input").and_then(|x| x.as_str()).unwrap_or("").to_string();
        return vpn_blocking(async move {
            let joined = tokio::task::spawn_blocking(move || vpn::save_profiles(&input));
            match tokio::time::timeout(Duration::from_secs(30), joined).await {
                Ok(Ok(Ok(v))) => Ok(v),
                Ok(Ok(Err(msg))) => Err(vpn_err(StatusCode::UNPROCESSABLE_ENTITY, "vpn_invalid", msg)),
                Ok(Err(_)) => Err(vpn_err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось сохранить VPN-профиль")),
                Err(_) => Err(vpn_err(StatusCode::GATEWAY_TIMEOUT, "timeout", "Превышено время ожидания сохранения профиля (30 с)")),
            }
        }).await;
    }
    if path == "/vpn/profiles/delete" {
        if method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if !same_origin_only(headers) {
            return plain(StatusCode::FORBIDDEN, "forbidden");
        }
        let Ok(collected) = Limited::new(body, 4096).collect().await else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Слишком большой запрос" }));
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Некорректный JSON в запросе" }));
        };
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        return vpn_blocking(async move {
            match tokio::task::spawn_blocking(move || vpn::delete_profile(&id)).await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(msg)) => Err(vpn_err(StatusCode::UNPROCESSABLE_ENTITY, "vpn_invalid", msg)),
                Err(_) => Err(vpn_err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось удалить VPN-профиль")),
            }
        }).await;
    }
    if path == "/vpn/endpoint" {
        if method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if !same_origin_only(headers) {
            return plain(StatusCode::FORBIDDEN, "forbidden");
        }
        let Ok(collected) = Limited::new(body, 4096).collect().await else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Слишком большой запрос" }));
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Некорректный JSON в запросе" }));
        };
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(0);
        if port == 0 || port > 65535 {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_port", "message": "Укажите корректный порт VPN-сервера (1–65535)" }));
        }
        let port = port as u16;
        return vpn_blocking(async move {
            match tokio::task::spawn_blocking(move || vpn::check_endpoint(&host, port)).await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err((code, msg))) => Err(vpn_err(StatusCode::UNPROCESSABLE_ENTITY, &code, msg)),
                Err(_) => Err(vpn_err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось проверить VPN-сервер")),
            }
        }).await;
    }
    if path == "/vpn/analyze" || path == "/vpn/fetch" {
        if method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if !same_origin_only(headers) {
            return plain(StatusCode::FORBIDDEN, "forbidden");
        }
        let Ok(collected) = Limited::new(body, 2 * 1024 * 1024).collect().await else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Слишком большой запрос: конфиг или подписка ограничены 1 МБ" }));
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "bad_request", "message": "Некорректный JSON в запросе" }));
        };
        let input = v.get("input").or_else(|| v.get("url")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        if input.trim().is_empty() {
            let msg = if path == "/vpn/fetch" { "Укажите HTTPS-ссылку на подписку ANWSC(VPN)" } else { "Вставьте конфиг ANWSC(VPN) или HTTPS-ссылку на подписку" };
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "empty_input", "message": msg }));
        }
        if input.len() > 2 * 1024 * 1024 {
            return vpn_json(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "too_large", "message": "Конфиг слишком большой (максимум 1 МБ)" }));
        }
        let is_fetch = path == "/vpn/fetch";
        let fut = async move {
            let joined = tokio::task::spawn_blocking(move || {
                if is_fetch { vpn::fetch_public(&input) } else { vpn::analyze_public(&input) }
            });
            match tokio::time::timeout(Duration::from_secs(30), joined).await {
                Ok(Ok(Ok(v))) => Ok(v),
                Ok(Ok(Err(msg))) => Err(vpn_err(StatusCode::UNPROCESSABLE_ENTITY, "vpn_invalid", msg)),
                Ok(Err(_)) => Err(vpn_err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось обработать VPN-конфиг")),
                Err(_) => Err(vpn_err(StatusCode::GATEWAY_TIMEOUT, "timeout", "Превышено время ожидания загрузки подписки (30 с)")),
            }
        };
        return vpn_blocking(fut).await;
    }
    json_body(json!({"error": "not_found", "message": "Неизвестный метод VPN API"}).to_string())
}

async fn handle(req: Request<Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    if parts.method == Method::OPTIONS {
        return cors_preflight(&parts.headers);
    }
    if path == "/proxy" {
        return handle_proxy(parts.method, parts.uri, parts.headers, body, &state).await;
    }
    if path == "/health" {
        return json_body("{\"ok\":true}".to_string());
    }
    if path == "/scan" {
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return handle_scan(body, &parts.headers, &state).await;
    }
    if path == "/resolve" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return handle_resolve(parts.uri).await;
    }
    if path == "/cve" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return handle_cve(&state, parts.uri).await;
    }
    if path == "/outage" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return outage::handle_outage(&state, parts.uri).await;
    }
    if path == "/ai" {
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return ai::handle_ai(body, same_origin_only(&parts.headers), &state).await;
    }
    if path == "/ai/check" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return ai::handle_ai_models(parts.uri, &state).await;
    }
    if path == "/speedtest" {
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return speedtest::handle_speedtest(body, &parts.headers, &state).await;
    }
    if path == "/speedtest/status" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return speedtest::handle_speedtest_status(&parts.uri);
    }
    if path == "/wifi/status" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return wifi::handle_status().await;
    }
    if path == "/wifi/crack" {
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return wifi::handle_crack(body, same_origin_only(&parts.headers)).await;
    }
    if path == "/vpn" || path.starts_with("/vpn/") {
        return handle_vpn(&parts.method, &path, parts.uri, body, &parts.headers).await;
    }
    serve_static(&parts.method, &path, &parts.headers)
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    #[allow(deprecated)]
    let provider_probe = Arc::new(rustls::crypto::ring::default_provider());
    let mut probe_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider_probe))
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider_probe)))
        .with_no_client_auth();
    probe_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let state = Arc::new(State {
        tls: TlsConnector::from(Arc::new(cfg)),
        probe_tls: TlsConnector::from(Arc::new(probe_cfg)),
        cve_cache: Mutex::new(HashMap::new()),
        outage_cache: Mutex::new(HashMap::new()),
    });

    let host: std::net::IpAddr = std::env::var("HOST")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let addr = SocketAddr::new(host, port);
    let listener = TcpListener::bind(addr).await.expect("bind");
    println!("ANWSC(Analizator) (Rust): http://{}:{} (HOST={}, PORT={})", host, port, host, port);
    println!("API-прокси: /proxy?url=... (check-host.net, speedtest-ru.ru, detector404.ru, downdetector.com, 2ip.io, virustotal.com)");
    println!("AI: POST /ai (OpenAI-совместимые API), GET /ai/check?base=...");
    println!("VPN (ANWSC VPN): GET /vpn/status, POST/GET /vpn/profiles, POST /vpn/profiles/delete, POST /vpn/analyze, POST /vpn/fetch, POST /vpn/endpoint, GET /vpn/network-test, GET /vpn/updates");
    println!("Аудит: /scan (уязвимости портов), /cve, /outage (Detector404 и Downdetector), /resolve, /speedtest (speedtest.net, живые сэмплы), /wifi/status, /wifi/crack");
    println!("Статика встроена в бинарник: {} файлов, gzip + ETag", ASSETS.len());

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("Остановлено.");
                break;
            }
            res = listener.accept() => {
                let Ok((stream, _peer)) = res else { continue };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(handle(req, state).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn hm(origin: Option<&str>, host: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(o) = origin { h.insert(header::ORIGIN, o.parse().unwrap()); }
        if let Some(ho) = host { h.insert(header::HOST, ho.parse().unwrap()); }
        h
    }

    #[test]
    fn same_origin_checks() {
        assert!(same_origin_only(&hm(None, Some("127.0.0.1:8092"))));
        assert!(same_origin_only(&hm(Some("null"), Some("127.0.0.1:8092"))));
        assert!(same_origin_only(&hm(Some("http://localhost:8092"), Some("localhost:8092"))));
        assert!(same_origin_only(&hm(Some("http://192.168.1.5:8092"), Some("192.168.1.5:8092"))));
        assert!(!same_origin_only(&hm(Some("http://evil.example"), Some("192.168.1.5:8092"))));
        assert!(!same_origin_only(&hm(Some("http://localhost.evil.example"), Some("127.0.0.1:8092"))));
        assert!(!same_origin_only(&hm(Some("http://127.0.0.1.evil.example"), None)));
        assert!(!same_origin_only(&hm(Some("http://192.168.1.5:9999"), Some("192.168.1.5:8092"))));
    }

    #[test]
    fn preflight_headers() {
        let r = cors_preflight(&hm(Some("null"), Some("127.0.0.1:8092")));
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(r.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "null");
        let bad = cors_preflight(&hm(Some("https://evil.example"), Some("127.0.0.1:8092")));
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
    }
}
