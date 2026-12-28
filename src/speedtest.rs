//! Вторая проверка скорости — через сервис speedtest.net (Ookla):
//! сервер находит ближайший узел speedtest.net, измеряет задержку,
//! загрузку и отдачу и возвращает посекундные сэмплы для живых графиков.

use crate::{json_body, json_error, same_origin_only, BoxError, State};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use url::Url;

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";
const DOWN_SECS: u64 = 10;
const UP_SECS: u64 = 8;
const STREAMS_DOWN: usize = 4;
const STREAMS_UP: usize = 3;
const UPLOAD_CHUNK: usize = 512 * 1024;

static JOBS: OnceLock<Mutex<HashMap<String, Arc<Mutex<JobState>>>>> = OnceLock::new();
static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct JobState {
    phase: String,
    ping_ms: f64,
    jitter_ms: f64,
    server: Option<Value>,
    down_avg: f64,
    up_avg: f64,
    down: Vec<f64>,
    up: Vec<f64>,
    done: bool,
    error: Option<String>,
    started: f64,
}

impl JobState {
    fn new() -> Self {
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0);
        JobState { phase: "starting".into(), ping_ms: 0.0, jitter_ms: 0.0, server: None, down_avg: 0.0, up_avg: 0.0, down: Vec::new(), up: Vec::new(), done: false, error: None, started }
    }
}

fn jobs() -> &'static Mutex<HashMap<String, Arc<Mutex<JobState>>>> {
    JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn update_job(job: &Arc<Mutex<JobState>>, f: impl FnOnce(&mut JobState)) {
    if let Ok(mut g) = job.lock() { f(&mut g); }
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

async fn connect(tls: &TlsConnector, host: &str, port: u16, use_tls: bool) -> Result<Box<dyn AsyncStream>, BoxError> {
    let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "connect timeout")??;
    let _ = tcp.set_nodelay(true);
    if use_tls {
        let sni = ServerName::try_from(host.to_string())?;
        Ok(Box::new(tls.connect(sni, tcp).await?))
    } else {
        Ok(Box::new(tcp))
    }
}

fn host_header(host: &str, port: u16, use_tls: bool) -> String {
    if (use_tls && port == 443) || (!use_tls && port == 80) { host.to_string() } else { format!("{}:{}", host, port) }
}

async fn request_once(tls: &TlsConnector, host: &str, port: u16, use_tls: bool, method: Method, path: &str, body: Bytes, max_bytes: usize) -> Result<(StatusCode, Bytes), BoxError> {
    let io = connect(tls, host, port, use_tls).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move { let _ = conn.await; });
    let mut rb = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::HOST, host_header(host, port, use_tls))
        .header(header::USER_AGENT, UA)
        .header(header::ACCEPT, "*/*")
        .header(header::ACCEPT_ENCODING, "identity");
    if method == Method::POST { rb = rb.header(header::CONTENT_TYPE, "application/octet-stream"); }
    let req = rb.body(Full::new(body))?;
    let resp = sender.send_request(req).await?;
    let (parts, up_body) = resp.into_parts();
    let bytes = Limited::new(up_body, max_bytes).collect().await?.to_bytes();
    Ok((parts.status, bytes))
}

async fn fetch_servers(tls: &TlsConnector) -> Result<Vec<Value>, BoxError> {
    let (st, bytes) = tokio::time::timeout(
        Duration::from_secs(12),
        request_once(tls, "www.speedtest.net", 443, true, Method::GET, "/api/js/servers?engine=js&limit=12", Bytes::new(), 512 * 1024),
    ).await.map_err(|_| "speedtest.net timeout")??;
    if !st.is_success() { return Err(format!("speedtest.net servers HTTP {}", st.as_u16()).into()); }
    let v: Value = serde_json::from_slice(&bytes)?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

#[derive(Clone)]
struct Server {
    name: String,
    sponsor: String,
    country: String,
    host: String,
    port: u16,
    id: String,
    distance: Value,
    base: String,
    use_tls: bool,
}

fn parse_server(v: &Value) -> Option<Server> {
    let url = v.get("url")?.as_str()?;
    let u = Url::parse(url).ok()?;
    let host = u.host_str()?.trim_matches(['[', ']']).to_string();
    if host.is_empty() || host.len() > 253 || host.contains('/') { return None; }
    let port = u.port().unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let path = u.path().trim_end_matches('/');
    let base = path.trim_end_matches("/upload.php").to_string();
    Some(Server {
        name: v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        sponsor: v.get("sponsor").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        country: v.get("country").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        host, port,
        id: v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        distance: v.get("distance").cloned().unwrap_or(Value::Null),
        base,
        use_tls: v.get("https_functional").and_then(|x| x.as_i64()).unwrap_or(0) == 1,
    })
}

fn round1(v: f64) -> f64 { (v * 10.0).round() / 10.0 }

async fn probe_latency(tls: &TlsConnector, srv: &Server, n: usize) -> Result<(f64, f64), BoxError> {
    let url = format!("{}/latency.txt", srv.base);
    let mut vals = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        let (st, _) = tokio::time::timeout(
            Duration::from_secs(4),
            request_once(tls, &srv.host, srv.port, srv.use_tls, Method::GET, &url, Bytes::new(), 1024),
        ).await.map_err(|_| "latency timeout")??;
        if !st.is_success() { return Err(format!("latency HTTP {}", st.as_u16()).into()); }
        vals.push(t0.elapsed().as_secs_f64() * 1000.0);
        tokio::time::sleep(Duration::from_millis(90)).await;
    }
    let avg = vals.iter().sum::<f64>() / vals.len() as f64;
    let jitter = if vals.len() > 1 {
        vals.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (vals.len() - 1) as f64
    } else { 0.0 };
    Ok((avg, jitter))
}

async fn probe_upload(tls: &TlsConnector, srv: &Server) -> bool {
    let chunk = Bytes::from(vec![b'0'; 32 * 1024]);
    let path = format!("{}/upload.php?probe=1", srv.base);
    let total = Arc::new(AtomicU64::new(0));
    match tokio::time::timeout(
        Duration::from_secs(5),
        upload_once(tls, Arc::new(srv.clone()), &path, chunk, total),
    ).await {
        Ok(Ok(())) => true,
        _ => false,
    }
}

async fn download_stream(tls: &TlsConnector, srv: Arc<Server>, path: String, total: Arc<AtomicU64>, deadline: Instant) -> Result<(), BoxError> {
    let io = connect(tls, &srv.host, srv.port, srv.use_tls).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move { let _ = conn.await; });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, host_header(&srv.host, srv.port, srv.use_tls))
        .header(header::USER_AGENT, UA)
        .header(header::ACCEPT_ENCODING, "identity")
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    if !resp.status().is_success() { return Err(format!("download HTTP {}", resp.status().as_u16()).into()); }
    let mut body: Incoming = resp.into_body();
    while let Some(frame_res) = body.frame().await {
        if Instant::now() >= deadline { break; }
        match frame_res {
            Ok(frame) => { if let Some(d) = frame.data_ref() { total.fetch_add(d.len() as u64, Ordering::Relaxed); } }
            Err(_) => break,
        }
    }
    Ok(())
}

async fn upload_once(tls: &TlsConnector, srv: Arc<Server>, path: &str, chunk: Bytes, total: Arc<AtomicU64>) -> Result<(), BoxError> {
    let (st, _) = request_once(tls, &srv.host, srv.port, srv.use_tls, Method::POST, path, chunk.clone(), 4096).await?;
    if !st.is_success() { return Err(format!("upload HTTP {}", st.as_u16()).into()); }
    total.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    Ok(())
}

async fn sample_loop(total: Arc<AtomicU64>, secs: u64, tasks: &mut JoinSet<()>, job: Option<(Arc<Mutex<JobState>>, &'static str)>) -> (f64, Vec<f64>) {
    let start = Instant::now();
    let mut samples: Vec<f64> = Vec::new();
    let mut prev_bytes = 0u64;
    let mut prev_at = start;
    let mut last_second = 0.0f64;
    loop {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let now = Instant::now();
        let elapsed = now.duration_since(start).as_secs_f64();
        let cur = total.load(Ordering::Relaxed);
        let sec = elapsed.floor();
        if sec > last_second {
            let dt = now.duration_since(prev_at).as_secs_f64().max(0.001);
            let mbps = (cur.saturating_sub(prev_bytes)) as f64 * 8.0 / dt / 1_000_000.0;
            let val = round1(mbps);
            samples.push(val);
            if let Some((ref j, phase)) = job {
                let inst_avg = cur as f64 * 8.0 / elapsed.max(0.05) / 1_000_000.0;
                update_job(j, |st| {
                    if phase == "download" { st.down.push(val); st.down_avg = round1(inst_avg); }
                    else { st.up.push(val); st.up_avg = round1(inst_avg); }
                });
            }
            prev_bytes = cur;
            prev_at = now;
            last_second = sec;
        }
        if elapsed >= secs as f64 {
            let dt = now.duration_since(prev_at).as_secs_f64();
            if dt > 0.05 {
                let mbps = (cur.saturating_sub(prev_bytes)) as f64 * 8.0 / dt / 1_000_000.0;
                let val = round1(mbps);
                samples.push(val);
                if let Some((ref j, phase)) = job {
                    update_job(j, |st| {
                        if phase == "download" { st.down.push(val); } else { st.up.push(val); }
                    });
                }
            }
            break;
        }
        if elapsed > 3.5 && cur == 0 { break; }
    }
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let avg = total.load(Ordering::Relaxed) as f64 * 8.0 / elapsed / 1_000_000.0;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    (round1(avg), samples)
}

async fn measure_download(tls: &TlsConnector, srv: Arc<Server>, secs: u64, job: Arc<Mutex<JobState>>) -> (f64, Vec<f64>) {
    let total = Arc::new(AtomicU64::new(0));
    let deadline = Instant::now() + Duration::from_secs(secs + 1);
    let mut tasks = JoinSet::new();
    for i in 0..STREAMS_DOWN {
        let tls = tls.clone();
        let srv = Arc::clone(&srv);
        let total = Arc::clone(&total);
        tasks.spawn(async move {
            loop {
                if Instant::now() >= deadline { break; }
                let path = format!("{}/download?size=25000000&x={}", srv.base, i);
                let fut = download_stream(&tls, Arc::clone(&srv), path, Arc::clone(&total), deadline);
                match tokio::time::timeout(Duration::from_secs(14), fut).await {
                    Ok(Ok(())) => {}
                    _ => tokio::time::sleep(Duration::from_millis(150)).await,
                }
            }
        });
    }
    let (avg, samples) = sample_loop(total, secs, &mut tasks, Some((Arc::clone(&job), "download"))).await;
    update_job(&job, |st| st.down_avg = avg);
    (avg, samples)
}

async fn measure_upload(tls: &TlsConnector, srv: Arc<Server>, secs: u64, job: Arc<Mutex<JobState>>) -> (f64, Vec<f64>) {
    let total = Arc::new(AtomicU64::new(0));
    let deadline = Instant::now() + Duration::from_secs(secs + 1);
    let chunk = Bytes::from(vec![b'0'; UPLOAD_CHUNK]);
    let mut tasks = JoinSet::new();
    for i in 0..STREAMS_UP {
        let tls = tls.clone();
        let srv = Arc::clone(&srv);
        let total = Arc::clone(&total);
        let chunk = chunk.clone();
        tasks.spawn(async move {
            loop {
                if Instant::now() >= deadline { break; }
                let path = format!("{}/upload.php?x={}", srv.base, i);
                let fut = upload_once(&tls, Arc::clone(&srv), &path, chunk.clone(), Arc::clone(&total));
                match tokio::time::timeout(Duration::from_secs(14), fut).await {
                    Ok(Ok(())) => {}
                    _ => tokio::time::sleep(Duration::from_millis(150)).await,
                }
            }
        });
    }
    let (avg, samples) = sample_loop(total, secs, &mut tasks, Some((Arc::clone(&job), "upload"))).await;
    update_job(&job, |st| st.up_avg = avg);
    (avg, samples)
}

async fn run_test(tls: TlsConnector, job: Arc<Mutex<JobState>>) -> Result<Value, BoxError> {
    update_job(&job, |st| st.phase = "finding".into());
    let raw = fetch_servers(&tls).await?;
    let mut servers: Vec<Server> = raw.iter().filter_map(parse_server).collect();
    if servers.is_empty() { return Err("speedtest.net: список серверов пуст".into()); }
    servers.truncate(8);
    // Параллельно проверяем задержку и возможность отдачи у нескольких узлов:
    // некоторые серверы Ookla принимают только скачивание, поэтому для теста
    // выбираем ближайший узел, который умеет и upload, и download.
    let mut probes = JoinSet::new();
    for srv in servers.into_iter() {
        let tls = tls.clone();
        probes.spawn(async move {
            let r = probe_latency(&tls, &srv, 2).await;
            let upok = if r.is_ok() { probe_upload(&tls, &srv).await } else { false };
            (srv, r, upok)
        });
    }
    let mut cands: Vec<(Server, f64, f64, bool)> = Vec::new();
    while let Some(res) = probes.join_next().await {
        let Ok((srv, r, upok)) = res else { continue };
        if let Ok((lat, jit)) = r {
            cands.push((srv, lat, jit, upok));
        }
    }
    if cands.is_empty() { return Err("speedtest.net: ни один сервер не ответил".into()); }
    // Сначала узлы с рабочей отдачей, внутри группы — по задержке.
    cands.sort_by(|a, b| b.3.cmp(&a.3).then(a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal)));
    let (srv, _probe_lat, _probe_jit, _) = cands.remove(0);
    let srv = Arc::new(srv);
    let server_info = json!({
        "id": srv.id, "name": srv.name, "sponsor": srv.sponsor, "country": srv.country,
        "host": srv.host, "port": srv.port, "https": srv.use_tls, "distance_km": srv.distance,
    });
    update_job(&job, |st| { st.phase = "ping".into(); st.server = Some(server_info.clone()); });
    let (ping, jitter) = probe_latency(&tls, &srv, 6).await.unwrap_or((_probe_lat, _probe_jit));
    update_job(&job, |st| { st.ping_ms = round1(ping); st.jitter_ms = round1(jitter); st.phase = "download".into(); });
    let (download, down_samples) = measure_download(&tls, Arc::clone(&srv), DOWN_SECS, Arc::clone(&job)).await;
    update_job(&job, |st| { st.down_avg = download; st.phase = "upload".into(); });
    let (mut upload, mut up_samples) = measure_upload(&tls, Arc::clone(&srv), UP_SECS, Arc::clone(&job)).await;
    let mut upload_server: Option<Value> = None;
    // Если выбранный узел внезапно не принял отдачу — пробуем следующий узел из списка.
    if upload <= 0.02 && cands.iter().any(|c| c.3) {
        for (alt, _, _, upok) in cands.iter() {
            if !*upok { continue; }
            update_job(&job, |st| { st.up.clear(); st.up_avg = 0.0; });
            let alt = Arc::new(alt.clone());
            let (u2, s2) = measure_upload(&tls, Arc::clone(&alt), UP_SECS, Arc::clone(&job)).await;
            if u2 > upload {
                upload = u2; up_samples = s2;
                upload_server = Some(json!({
                    "id": alt.id, "name": alt.name, "sponsor": alt.sponsor, "country": alt.country,
                    "host": alt.host, "port": alt.port, "https": alt.use_tls, "distance_km": alt.distance,
                }));
                update_job(&job, |st| { st.up_avg = upload; st.up = up_samples.clone(); });
            }
            if upload > 0.02 { break; }
        }
    }
    update_job(&job, |st| st.up_avg = upload);
    let mut down = down_samples;
    let mut up = up_samples;
    // Отбрасываем нулевые «прогревы» в начале, но оставляем форму кривой.
    if down.len() > 4 && down[0] < 0.15 * download { down.remove(0); }
    if up.len() > 4 && up[0] < 0.15 * upload { up.remove(0); }
    if download <= 0.0 && upload <= 0.0 { return Err("speedtest.net: не удалось измерить скорость".into()); }
    Ok(json!({
        "ok": true,
        "service": "speedtest.net",
        "server": {
            "id": srv.id,
            "name": srv.name,
            "sponsor": srv.sponsor,
            "country": srv.country,
            "host": srv.host,
            "port": srv.port,
            "https": srv.use_tls,
            "distance_km": srv.distance,
        },
        "ping_ms": round1(ping),
        "jitter_ms": round1(jitter),
                "upload_server": upload_server,
        "upload_server": upload_server,
        "download_mbps": download,
        "upload_mbps": upload, "upload_mbps": upload,
        "download_samples": down,
        "upload_samples": up,
        "down_secs": DOWN_SECS,
        "up_secs": UP_SECS,
    }))
}

pub async fn handle_speedtest(body: Incoming, headers: &HeaderMap, state: &State) -> Response<Full<Bytes>> {
    if !same_origin_only(headers) {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"{\"error\":\"forbidden\"}")))
            .expect("response");
    }
    let _ = Limited::new(body, 4096).collect().await;
    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let id = format!("st-{}-{}", now, seq);
    let job = Arc::new(Mutex::new(JobState::new()));
    if let Ok(mut map) = jobs().lock() {
        map.retain(|_, j| j.lock().map(|s| !s.done || s.started + 300_000.0 > now as f64).unwrap_or(false));
        map.insert(id.clone(), Arc::clone(&job));
    }
    let tls = state.tls.clone();
    tokio::spawn(async move {
        let res = tokio::time::timeout(Duration::from_secs(45), run_test(tls, Arc::clone(&job))).await;
        match res {
            Ok(Ok(_)) => update_job(&job, |st| { st.phase = "done".into(); st.done = true; }),
            Ok(Err(e)) => {
                eprintln!("speedtest.net: {}", e);
                update_job(&job, |st| { st.error = Some(e.to_string()); st.phase = "error".into(); st.done = true; });
            }
            Err(_) => update_job(&job, |st| { st.error = Some("timeout".into()); st.phase = "error".into(); st.done = true; }),
        }
    });
    json_body(json!({ "ok": true, "id": id, "service": "speedtest.net" }).to_string())
}

pub fn handle_speedtest_status(uri: &hyper::Uri) -> Response<Full<Bytes>> {
    let id = uri.query().and_then(|q| crate::query_param(q, "id")).unwrap_or_default();
    let job = jobs().lock().ok().and_then(|m| m.get(&id).cloned());
    let Some(job) = job else { return json_error("not_found"); };
    let st = match job.lock() { Ok(g) => g.clone(), Err(_) => return json_error("busy") };
    json_body(json!({
        "ok": true,
        "id": id,
        "service": "speedtest.net",
        "phase": st.phase,
        "done": st.done,
        "error": st.error,
        "ping_ms": st.ping_ms,
        "jitter_ms": st.jitter_ms,
        "server": st.server,
        "download_mbps": st.down_avg,
        "upload_mbps": st.up_avg,
        "download_samples": st.down,
        "upload_samples": st.up,
        "down_secs": DOWN_SECS,
        "up_secs": UP_SECS,
    }).to_string())
}
