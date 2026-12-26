use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::convert::Infallible;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

const MAX_REQ_BODY: usize = 1024 * 1024;
const MAX_UPSTREAM_BODY: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_TIMEOUT: Duration = Duration::from_secs(40);

type BoxError = Box<dyn Error + Send + Sync>;

struct State {
    tls: TlsConnector,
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
) -> Result<(Option<String>, Bytes), BoxError> {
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
    let up_req = rb.body(Full::new(body))?;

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
    Ok((content_type, bytes))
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

    let fut = proxy_upstream(
        state,
        host,
        port,
        path_and_query,
        up_method,
        content_type,
        body_bytes,
    );
    match tokio::time::timeout(PROXY_TIMEOUT, fut).await {
        Ok(Ok((ctype, bytes))) => Response::builder()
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

async fn handle(req: Request<Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    if path == "/proxy" {
        return handle_proxy(parts.method, parts.uri, parts.headers, body, &state).await;
    }
    if path == "/health" {
        return json_body("{\"ok\":true}".to_string());
    }
    serve_static(&parts.method, path, &parts.headers)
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

    let state = Arc::new(State {
        tls: TlsConnector::from(Arc::new(cfg)),
    });

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(addr).await.expect("bind");
    println!("NetTools (Rust): http://localhost:{}", port);
    println!("API-прокси: /proxy?url=... (check-host.net, speedtest-ru.ru)");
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
