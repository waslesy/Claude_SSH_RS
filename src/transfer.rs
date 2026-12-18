use crate::{
    auth::{Auth, pending_id},
    config::{Config, SshConfig},
    pool::Pool,
    ssh,
};
use axum::{
    Form, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode as S, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use data_encoding::BASE64URL_NOPAD;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::process::Stdio;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::timeout;

const BLOCK: usize = 65536;
const BATCH: usize = 64 * BLOCK;
const PENDING: Duration = Duration::from_secs(600);
const IDLE: Duration = Duration::from_secs(3600);
const LIFETIME: Duration = Duration::from_secs(86400);
#[derive(Deserialize, JsonSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Upload,
    Download,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub host: String,
    pub path: String,
    pub direction: Direction,
    #[schemars(description = "仅本机 stdio：把远端文件保存到这个本机绝对路径；须同时给 code。")]
    pub local_path: Option<std::path::PathBuf>,
    #[schemars(description = "仅本机 stdio 保存时必需：用户提供的 6 位 TOTP 码。")]
    pub code: Option<String>,
}

struct Ticket {
    host: String,
    ssh: SshConfig,
    path: String,
    dir: Direction,
    gate: Arc<AsyncMutex<Grant>>,
}
struct Grant {
    deadline: Instant,
    expires: Option<Instant>,
    password: String,
    failures: u8,
    cookie: Option<String>,
    upload: Option<(u64, String)>,
    completion: Completion,
    writer: Option<(Instant, tokio::process::Child)>,
}
impl Grant {
    fn redeem(&mut self, token: String, now: Instant) {
        self.cookie = Some(token);
        self.password.clear();
        self.expires = Some(now + LIFETIME);
        self.progress(now);
    }

    // Called under the exclusive grant only on redemption or admitted I/O.
    // A long response cannot refresh HTTP headers. The cookie lives until the
    // absolute cap; the server enforces the shorter inactivity limit.
    fn progress(&mut self, now: Instant) {
        if let Some(cap) = self.expires {
            self.deadline = (now + IDLE).min(cap);
        }
    }
}
#[derive(PartialEq, Eq)]
enum Completion {
    Pending,
    Published, // Gateway recorded success; remote receipt cleanup is pending.
    Done,
}
pub struct Transfers {
    auth: Arc<Auth>,
    config: Arc<Config>,
    pool: Arc<Pool>,
    entries: Mutex<HashMap<String, Arc<Ticket>>>,
    slots: Arc<Semaphore>,
}
impl Transfers {
    pub fn new(auth: Arc<Auth>, config: Arc<Config>, pool: Arc<Pool>) -> Self {
        Self {
            auth,
            config,
            pool,
            entries: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(2)),
        }
    }
    pub fn issue(&self, q: Request) -> Result<Value, String> {
        if q.local_path.is_some() {
            return Err("本机保存不走链接兑换；去掉 local_path 或改用本机保存参数".into());
        }
        let ssh = self.target(&q.host, &q.path)?.clone();
        let key = pending_id()?;
        let mut pw = [0; 16];
        getrandom::fill(&mut pw).map_err(|_| "无法生成传输密码")?;
        let password = BASE64URL_NOPAD.encode(&pw);
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= 32 {
            return Err("临时链接已达上限".into());
        }
        entries.insert(
            key.clone(),
            Arc::new(Ticket {
                host: q.host,
                ssh,
                path: q.path,
                dir: q.direction,
                gate: Arc::new(AsyncMutex::new(Grant {
                    deadline: Instant::now() + PENDING,
                    expires: None,
                    password: password.clone(),
                    failures: 0,
                    cookie: None,
                    upload: None,
                    completion: Completion::Pending,
                    writer: None,
                })),
            }),
        );
        Ok(
            json!({"state":"pending","url":format!("{}/file/{key}/", self.auth.origin()),"password":password,"request_ttl_seconds":600}),
        )
    }
    fn target(&self, host: &str, path: &str) -> Result<&SshConfig, String> {
        if !path.starts_with('/')
            || path.len() > 4096
            || path.chars().any(char::is_control)
            || path[1..]
                .split('/')
                .any(|x| x.is_empty() || x == "." || x == "..")
        {
            return Err("需要规范的远端绝对文件路径".into());
        }
        let h = self
            .config
            .hosts
            .iter()
            .find(|h| h.alias == host)
            .ok_or("未知主机别名")?;
        h.ssh.as_ref().ok_or_else(|| "未配置 SSH".into())
    }

    pub async fn save_local(&self, q: Request) -> Result<Value, String> {
        use sha2::{Digest, Sha256};
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let local = q.local_path.as_ref().ok_or("本机保存需要 local_path")?;
        let code = q.code.as_deref().ok_or("本机保存需要用户提供的 TOTP 码")?;
        let cfg = self.target(&q.host, &q.path)?;
        let parent = local
            .parent()
            .filter(|_| local.is_absolute() && local.file_name().is_some())
            .ok_or("需要本机绝对文件路径")?;
        if local.symlink_metadata().is_ok() {
            return Err("本机目标已存在".into());
        }
        let _slot = self.slots.try_acquire().map_err(|_| "传输繁忙")?;
        self.auth
            .consume_code(code.trim())
            .map_err(|_| "TOTP 无效、已使用或尝试过多")?;
        let mut source = Source::open(&self.pool, &q.host, cfg, &q.path)
            .await
            .map_err(|_| "远端源不可用")?;
        let stage = parent.join(format!(".claude-download-{}.part", pending_id()?));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .map_err(|e| format!("创建本机临时文件失败: {e}"))?;
        struct RemoveStage(std::path::PathBuf);
        impl Drop for RemoveStage {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let stage = RemoveStage(stage);
        let total = source.total;
        source.range(0, total).await.map_err(|_| "无法启动下载")?;
        let mut left = total;
        let mut hash = Sha256::new();
        while left > 0 {
            let bytes = source
                .block(&mut left)
                .await
                .map_err(|_| "远端文件变化或下载中断")?;
            file.write_all(&bytes)
                .map_err(|e| format!("写入本机文件失败: {e}"))?;
            hash.update(&bytes);
        }
        if total == 0 {
            source.finish().await.map_err(|_| "远端未确认空文件")?;
        }
        file.sync_all()
            .map_err(|e| format!("同步本机文件失败: {e}"))?;
        std::fs::hard_link(&stage.0, local).map_err(|e| format!("发布本机文件失败: {e}"))?;
        Ok(
            json!({"host":q.host,"state":"ok","bytes":total,"sha256":data_encoding::HEXLOWER.encode(&hash.finalize()),"localPath":local,
                "hud":format!("{} 已保存 {} 字节到 {}", q.host, total, local.display())}),
        )
    }

    fn get(&self, key: &str) -> Option<Arc<Ticket>> {
        self.entries.lock().unwrap().get(key).cloned()
    }
    // Take ownership across await: cancelled or broken requests must never leave
    // unread replies on a channel reused by a later PUT.
    async fn write_chunk(
        &self,
        t: &Ticket,
        key: &str,
        g: &mut Grant,
        offset: u64,
        body: &[u8],
    ) -> std::io::Result<Value> {
        let (total, identity) = g.upload.as_ref().unwrap();
        let mut child = match g.writer.take() {
            Some((at, c)) if at.elapsed() < Duration::from_secs(45) && c.id().is_some() => c,
            _ => {
                let deadline = tokio::time::Instant::now() + ssh::IO_BUDGET;
                let socket = self
                    .pool
                    .socket(&t.host, &t.ssh, deadline)
                    .await
                    .map_err(std::io::Error::other)?;
                let cmd = format!(
                    "{} {} {} stream {} {}",
                    ssh::helper(&t.ssh, "upload"),
                    ssh::quote(&t.path),
                    ssh::quote(key),
                    ssh::quote(identity),
                    total
                );
                ssh::channel(socket, &t.ssh, &cmd)
                    .stdin(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?
            }
        };
        let input = child.stdin.as_mut().unwrap();
        input.write_u64(offset).await?;
        input.write_u32(body.len() as u32).await?;
        input.write_all(body).await?;
        input.flush().await?;
        let mut ack = [0; 256];
        child.stdout.as_mut().unwrap().read_exact(&mut ack).await?;
        let v: Value = serde_json::from_slice(&ack)?;
        let next = offset + body.len() as u64;
        if next < *total && v["done"] == false && v["offset"] == next && v["persisted"] == next {
            g.writer = Some((Instant::now(), child));
        }
        Ok(v)
    }
    async fn remote(&self, t: &Ticket, key: &str, request: Chunk) -> Result<Value, String> {
        let op = match request {
            Chunk::Status => "status",
            Chunk::Clean => "clean",
        };
        let cmd = format!(
            "{} {} {} {op}",
            ssh::helper(&t.ssh, "upload"),
            ssh::quote(&t.path),
            ssh::quote(key)
        );
        let bytes = ssh::exchange(&self.pool, &t.host, &t.ssh, cmd, None, 100_000).await?;
        serde_json::from_slice(&bytes).map_err(|_| "远端未确认传输状态".into())
    }
    async fn clean(&self, t: &Ticket, key: &str) -> bool {
        self.remote(t, key, Chunk::Clean)
            .await
            .is_ok_and(|v| v["done"] == true)
    }
    async fn confirm(&self, t: &Ticket, key: &str, g: &mut Grant) {
        g.writer = None;
        g.completion = Completion::Published;
        if self.clean(t, key).await {
            g.completion = Completion::Done;
        }
    }
    pub fn start_cleanup(self: &Arc<Self>, cancel: tokio_util::sync::CancellationToken) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(30));
            let mut backlog = VecDeque::new();
            loop {
                tokio::select! { _ = cancel.cancelled() => break, _ = timer.tick() => {} }
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = state.cleanup_tick(&mut backlog, Instant::now()) => {},
                }
            }
        });
    }
    async fn cleanup_tick(&self, backlog: &mut VecDeque<(String, Arc<Ticket>)>, now: Instant) {
        let entries: Vec<_> = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|(k, t)| (k.clone(), t.clone()))
            .collect();
        for (key, t) in entries {
            let Ok(mut g) = t.gate.try_lock() else {
                continue;
            };
            if g.writer.as_ref().is_some_and(|(at, _)| {
                now.saturating_duration_since(*at) >= Duration::from_secs(45)
            }) || g.deadline <= now
            {
                g.writer = None;
            }
            if g.deadline > now {
                continue;
            }
            let pending = g.upload.is_some() && g.completion != Completion::Done;
            // Keep the expired entry inaccessible until there is room; never evict
            // another ticket's only cleanup record to admit this one.
            if pending && backlog.len() >= 128 {
                continue;
            }
            self.entries.lock().unwrap().remove(&key);
            if pending {
                drop(g);
                backlog.push_back((key, t));
            }
        }
        for _ in 0..backlog.len().min(8) {
            let Ok(_slot) = self.slots.try_acquire() else {
                break;
            };
            let Some((key, ticket)) = backlog.pop_front() else {
                break;
            };
            if !self.clean(&ticket, &key).await {
                backlog.push_back((key, ticket));
                break;
            }
        }
    }
}
enum Chunk {
    Status,
    Clean,
}
fn cookie_ok(headers: &HeaderMap, g: &Grant) -> bool {
    g.deadline > Instant::now()
        && g.cookie.as_ref().is_some_and(|cookie| {
            headers
                .get(header::COOKIE)
                .and_then(|h| h.to_str().ok())
                .is_some_and(|s| {
                    s.split(';').any(|p| {
                        p.trim()
                            .strip_prefix("claude_transfer=")
                            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(cookie.as_bytes())))
                    })
                })
        })
}
fn guarded(response: Response) -> Response {
    let mut r = response;
    for (key, val) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; connect-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        r.headers_mut().insert(
            header::HeaderName::from_static(key),
            header::HeaderValue::from_static(val),
        );
    }
    r
}
fn page(status: S, body: &str) -> Response {
    guarded((status, Html(format!("<!doctype html><html lang=zh><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Claude-SSH 文件传输</title><body>{body}</body></html>"))).into_response())
}
fn api(status: S, value: Value) -> Response {
    guarded((status, axum::Json(value)).into_response())
}
fn same_origin(h: &HeaderMap, state: &Transfers) -> bool {
    h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(state.auth.origin())
}
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
async fn view(
    State(state): State<Arc<Transfers>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(t) = state.get(&key) else {
        return page(S::NOT_FOUND, "链接已失效");
    };
    let g = t.gate.lock().await;
    if g.deadline <= Instant::now() {
        return page(S::NOT_FOUND, "链接已失效");
    }
    let action = if t.dir == Direction::Upload {
        "上传"
    } else {
        "下载"
    };
    let head = format!(
        "<h1>设备文件{action}</h1><p>主机：{}<br>文件：{}</p>",
        escape(&t.host),
        escape(&t.path)
    );
    let body = if cookie_ok(&headers, &g) {
        if t.dir == Direction::Download {
            "<p><a href='data' download>下载文件</a></p>"
        } else {
            "<p>中断后在同一个浏览器重新选择原文件，可继续上传。</p><input id='file' type=file><button id='send'>开始或继续</button><p id='result'></p><script src='../upload.js' defer></script>"
        }
    } else if g.cookie.is_none() && g.failures < 5 {
        // Native form POSTs send Origin: null under no-referrer. Send only the
        // origin (never the ticket path); keep the exact server-side check.
        concat!(
            "<form method=post autocomplete=off>",
            "<p><label>临时密码（明文显示）<br>",
            "<input name=ticket_key type=text inputmode=text size=24 placeholder='粘贴临时密码' ",
            "autocomplete=off autocapitalize=none autocorrect=off spellcheck=false enterkeyhint=next required></label></p>",
            "<p><label>六位动态码<br><input name=code type=text inputmode=numeric maxlength=6 ",
            "pattern='[0-9]{6}' autocomplete=one-time-code enterkeyhint=go required></label></p>",
            "<button>确认传输</button></form>"
        )
    } else {
        return page(S::NOT_FOUND, "链接已兑换或失效");
    };
    let mut response = page(
        S::OK,
        &format!(
            "{head}{body}<p>兑换后请使用同一浏览器。传输空闲 1 小时或兑换满 24 小时后，需重新申请链接。</p>"
        ),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("strict-origin"),
    );
    response
}
#[derive(Deserialize)]
struct Redeem {
    #[serde(alias = "ticket_key")]
    password: String,
    code: String,
}
async fn redeem(
    State(state): State<Arc<Transfers>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Redeem>,
) -> Response {
    if !same_origin(&headers, &state) {
        return page(S::FORBIDDEN, "来源不匹配");
    }
    let Some(t) = state.get(&key) else {
        return page(S::NOT_FOUND, "链接已失效");
    };
    let mut g = t.gate.lock().await;
    if g.deadline <= Instant::now() || g.cookie.is_some() || g.failures >= 5 {
        return page(S::NOT_FOUND, "链接已失效");
    }
    let pw_ok = bool::from(form.password.trim().as_bytes().ct_eq(g.password.as_bytes()));
    if !pw_ok {
        g.failures += 1;
        return page(S::FORBIDDEN, "密码或动态码无效");
    }
    match state.auth.consume_code(form.code.trim()) {
        Ok(()) => {}
        Err(status) => {
            if status != S::TOO_MANY_REQUESTS {
                g.failures += 1;
            }
            return page(status, "密码或动态码无效，或验证暂时限速");
        }
    }
    let Ok(token) = pending_id() else {
        return page(S::INTERNAL_SERVER_ERROR, "生成会话失败");
    };
    g.redeem(token.clone(), Instant::now());
    let secure = if state.auth.origin().starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    guarded((S::SEE_OTHER, [(header::LOCATION,format!("/file/{key}/")),(header::SET_COOKIE,format!("claude_transfer={token}; HttpOnly; SameSite=Strict; Max-Age={}; Path=/file/{key}/{secure}",LIFETIME.as_secs()))]).into_response())
}
fn get_u64(headers: &HeaderMap, k: &str) -> Option<u64> {
    headers.get(k)?.to_str().ok()?.parse().ok()
}
fn remote_error(v: Value) -> Response {
    let status = match v["error"].as_str() {
        Some("permission_denied") => S::FORBIDDEN,
        Some("storage_full") => S::INSUFFICIENT_STORAGE,
        Some("checksum_mismatch" | "invalid_parent") => S::UNPROCESSABLE_ENTITY,
        Some(
            "offset_conflict"
            | "destination_exists"
            | "destination_directory"
            | "stage_missing"
            | "busy",
        ) => S::CONFLICT,
        _ => return api(S::BAD_GATEWAY, json!({"error":"unknown_check_offset"})),
    };
    api(status, v)
}

fn published(total: u64, identity: &str) -> Response {
    api(
        S::OK,
        json!({"done":true,"offset":total,"persisted":total,"total":total,"identity":identity,
        "algorithm":"sha256-of-sha256-64k"}),
    )
}

async fn info(
    State(state): State<Arc<Transfers>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(t) = state.get(&key) else {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    };
    let mut g = t.gate.lock().await;
    if !cookie_ok(&headers, &g) || t.dir != Direction::Upload {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    }
    let upload = g.upload.as_ref();
    if let Some((total, identity)) = upload
        && g.completion != Completion::Pending
    {
        return published(*total, identity);
    }
    let Ok(_slot) = state.slots.try_acquire() else {
        return api(S::SERVICE_UNAVAILABLE, json!({"error":"busy"}));
    };
    match state.remote(&t, &key, Chunk::Status).await {
        Ok(v) if v.get("error").is_some() => remote_error(v),
        Ok(v) if v["done"] == true => {
            if let Some((total, identity)) = upload
                && (v.get("offset").is_none() || v["offset"] == *total)
            {
                let response = published(*total, identity);
                state.confirm(&t, &key, &mut g).await;
                return response;
            }
            api(S::BAD_GATEWAY, json!({"error":"invalid_receipt"}))
        }
        Ok(mut v)
            if v.get("done").is_none()
                && v["offset"]
                    .as_u64()
                    .is_some_and(|n| n <= upload.map_or(0, |u| u.0)) =>
        {
            if let Some((total, identity)) = upload {
                v["total"] = json!(total);
                v["identity"] = json!(identity);
            }
            api(S::OK, v)
        }
        _ => api(S::BAD_GATEWAY, json!({"error":"unknown_check_offset"})),
    }
}
// Keep the single 64 KiB legacy frame. Only the final slice may be unaligned.
fn valid_batch(size: usize, remaining: u64) -> bool {
    size <= BATCH
        && (size as u64 <= remaining)
        && (size as u64 == remaining
            || size == BLOCK
            || (size >= 4 * BLOCK && size.is_multiple_of(BLOCK)))
}
async fn put(
    State(state): State<Arc<Transfers>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !same_origin(&headers, &state) {
        return api(S::FORBIDDEN, json!({"error":"origin"}));
    }
    let (Some(offset), Some(total), Some(identity)) = (
        get_u64(&headers, "upload-offset"),
        get_u64(&headers, "upload-length"),
        headers.get("upload-identity").and_then(|v| v.to_str().ok()),
    ) else {
        return api(S::BAD_REQUEST, json!({"error":"missing_headers"}));
    };
    // Upload offsets must round-trip through JS Number.
    if total > (1u64 << 53) - 1 {
        return api(S::BAD_REQUEST, json!({"error":"invalid_length"}));
    }
    if identity.len() != 64
        || !identity.bytes().all(|b| b.is_ascii_hexdigit())
        || offset > total
        || !valid_batch(body.len(), total - offset)
    {
        return api(S::BAD_REQUEST, json!({"error":"invalid_chunk"}));
    }
    let Some(t) = state.get(&key) else {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    };
    let Ok(mut g) = t.gate.try_lock() else {
        return api(S::CONFLICT, json!({"error":"busy"}));
    };
    if !cookie_ok(&headers, &g) || t.dir != Direction::Upload {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    }
    if g.upload
        .as_ref()
        .is_some_and(|(n, id)| *n != total || id != identity)
    {
        return api(S::CONFLICT, json!({"error":"different_file"}));
    }
    if g.upload.is_none() && offset != 0 {
        return api(S::CONFLICT, json!({"error":"offset_conflict","offset":0}));
    }
    if g.completion != Completion::Pending {
        return published(total, identity);
    }
    let Ok(_slot) = state.slots.try_acquire() else {
        return api(S::SERVICE_UNAVAILABLE, json!({"error":"busy"}));
    };
    g.upload.get_or_insert_with(|| (total, identity.into()));
    // Final verification rereads the stage; allow ~32 MiB/s within the idle budget.
    let budget = if offset + body.len() as u64 == total {
        Duration::from_secs(15 + total.div_ceil(32 << 20))
            .max(Duration::from_secs(45))
            .min(IDLE)
    } else {
        ssh::IO_BUDGET
    };
    let reply = timeout(budget, state.write_chunk(&t, &key, &mut g, offset, &body)).await;
    match reply {
        Ok(Ok(v)) if v.get("error").is_some() => remote_error(v),
        Ok(Ok(v)) if v["done"] == true && v["offset"] == total => {
            g.progress(Instant::now());
            state.confirm(&t, &key, &mut g).await;
            published(total, identity)
        }
        Ok(Ok(v))
            if v["done"] == false
                && v["persisted"] == v["offset"]
                && v["offset"] == offset + body.len() as u64
                && offset + (body.len() as u64) < total =>
        {
            g.progress(Instant::now());
            api(S::OK, v)
        }
        _ => api(S::BAD_GATEWAY, json!({"error":"unknown_check_offset"})),
    }
}
fn single_range(header: &str, total: u64) -> Option<(u64, u64)> {
    let ranges =
        http_range_header::parse_range_header_with_max_ranges(header, std::num::NonZeroUsize::MIN)
            .ok()?;
    let r = ranges.validate(total).ok()?.pop()?;
    Some((*r.start(), r.end().checked_add(1)?))
}

async fn download(
    State(state): State<Arc<Transfers>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(t) = state.get(&key) else {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    };
    let Ok(g) = t.gate.clone().try_lock_owned() else {
        return api(S::CONFLICT, json!({"error":"busy"}));
    };
    if !cookie_ok(&headers, &g) || t.dir != Direction::Download {
        return api(S::NOT_FOUND, json!({"error":"expired"}));
    }
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return api(S::SERVICE_UNAVAILABLE, json!({"error":"busy"}));
    };
    let Ok(mut source) = Source::open(&state.pool, &t.host, &t.ssh, &t.path).await else {
        return api(S::BAD_GATEWAY, json!({"error":"source_unavailable"}));
    };
    let total = source.total;
    let etag = format!("\"{}\"", source.version);
    let range = headers.get(header::RANGE).and_then(|h| h.to_str().ok());
    let valid_match = headers
        .get(header::IF_RANGE)
        .is_none_or(|value| value.to_str().ok() == Some(etag.as_str()));
    let mut start = 0;
    let mut end = total;
    let mut status = S::OK;
    if let Some(range) = range.filter(|_| valid_match) {
        let parsed = single_range(range, total);
        let Some((a, b)) = parsed else {
            return guarded(
                (
                    S::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{total}"))],
                )
                    .into_response(),
            );
        };
        start = a;
        end = b;
        status = S::PARTIAL_CONTENT;
    }
    let mut response = axum::http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!(
                "attachment; filename*=UTF-8''{}",
                encode_name(t.path.rsplit('/').next().unwrap_or("download"))
            ),
        )
        .header(header::ETAG, etag)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, end - start);
    if status == S::PARTIAL_CONTENT {
        response = response.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{total}", end - 1),
        );
    }
    if source.range(start, end).await.is_err() {
        return api(S::BAD_GATEWAY, json!({"error":"source_unavailable"}));
    }
    if start == end {
        return if source.finish().await.is_ok() {
            guarded(response.body(Body::empty()).unwrap())
        } else {
            api(S::BAD_GATEWAY, json!({"error":"source_unavailable"}))
        };
    }
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let (_slot, mut grant) = (slot, g);
        let mut remaining = end - start;
        while remaining > 0 {
            let result = tokio::select! {
                _ = tx.closed() => break,
                result = source.block(&mut remaining) => result,
            };
            let failed = result.is_err();
            if !matches!(timeout(ssh::IO_BUDGET, tx.send(result)).await, Ok(Ok(()))) || failed {
                break;
            }
            grant.progress(Instant::now());
        }
    });
    let stream =
        futures_util::stream::unfold(rx, |mut rx| async { rx.recv().await.map(|b| (b, rx)) });
    guarded(response.body(Body::from_stream(stream)).unwrap())
}
struct Source {
    child: tokio::process::Child,
    out: tokio::process::ChildStdout,
    total: u64,
    version: String,
}

impl Source {
    async fn open(pool: &Pool, host: &str, cfg: &SshConfig, path: &str) -> std::io::Result<Self> {
        let deadline = tokio::time::Instant::now() + ssh::IO_BUDGET;
        let socket = pool
            .socket(host, cfg, deadline)
            .await
            .map_err(std::io::Error::other)?;
        let command = format!("{} {}", ssh::helper(cfg, "download"), ssh::quote(path));
        let mut child = ssh::channel(socket, cfg, &command)
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut out = child.stdout.take().unwrap();
        let mut meta = [0; 256];
        tokio::time::timeout_at(deadline, out.read_exact(&mut meta)).await??;
        #[derive(Deserialize)]
        struct Metadata {
            total: u64,
            version: String,
        }
        let Metadata { total, version } = serde_json::from_slice(&meta)?;
        Ok(Self {
            child,
            out,
            total,
            version,
        })
    }
    async fn range(&mut self, start: u64, end: u64) -> std::io::Result<()> {
        let mut input = self.child.stdin.take().unwrap();
        timeout(
            ssh::IO_BUDGET,
            input.write_all(format!("{start} {end}\n").as_bytes()),
        )
        .await?
    }
    async fn finish(&mut self) -> std::io::Result<()> {
        if timeout(ssh::IO_BUDGET, self.child.wait()).await??.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("source changed or incomplete"))
        }
    }
    async fn block(&mut self, remaining: &mut u64) -> std::io::Result<Bytes> {
        let mut bytes = vec![0; (*remaining).min(BLOCK as u64) as usize];
        timeout(ssh::IO_BUDGET, self.out.read_exact(&mut bytes)).await??;
        *remaining -= bytes.len() as u64;
        if *remaining == 0 {
            self.finish().await?;
        }
        Ok(Bytes::from(bytes))
    }
}

fn encode_name(name: &str) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            s.push(b as char)
        } else {
            write!(s, "%{b:02X}").unwrap();
        }
    }
    s
}
async fn script() -> Response {
    guarded(
        (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            include_str!("upload.js"),
        )
            .into_response(),
    )
}
pub fn routes(t: Arc<Transfers>) -> Router {
    Router::new()
        .route("/file/upload.js", get(script))
        .route(
            "/file/{key}/",
            get(view).post(redeem).layer(DefaultBodyLimit::max(BLOCK)),
        )
        .route("/file/{key}/offset", get(info))
        .route(
            "/file/{key}/data",
            get(download).put(put).layer(DefaultBodyLimit::max(BATCH)),
        )
        .with_state(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_digest_mismatch_stops_before_execution() {
        let cfg: SshConfig = toml::from_str(&format!(
            r#"
            address="127.0.0.1"
            port=22
            user="fixture"
            identity_file="/nonexistent"
            known_hosts_file="/nonexistent"
            file_helper={{path="/usr/bin/true",sha256="{}"}}
        "#,
            "0".repeat(64)
        ))
        .unwrap();
        for download in [true, false] {
            let command = ssh::helper(&cfg, if download { "download" } else { "upload" });
            assert!(!command.contains("python"));
            let status = std::process::Command::new("/bin/sh")
                .args(["-c", &command])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(126));
        }
    }

    #[test]
    fn transfer_progress_is_bounded_and_cookie_checks_do_not_renew() {
        let start = Instant::now();
        let mut g = Grant {
            deadline: start + PENDING,
            expires: None,
            password: String::new(),
            failures: 0,
            cookie: None,
            upload: None,
            completion: Completion::Pending,
            writer: None,
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "claude_transfer=fixture".parse().unwrap());
        assert!(!cookie_ok(&headers, &g));
        g.redeem("fixture".into(), start);
        assert!(cookie_ok(&headers, &g));
        assert_eq!(g.deadline, start + IDLE);
        for i in 1..=50 {
            let now = start + IDLE * i / 2;
            g.progress(now);
            assert_eq!(g.deadline, (now + IDLE).min(start + LIFETIME));
        }
        assert_eq!(g.deadline, start + LIFETIME);
        g.deadline = Instant::now();
        assert!(!cookie_ok(&headers, &g));
    }
    #[test]
    fn adaptive_batch_boundaries() {
        for size in [BLOCK, 4 * BLOCK, 5 * BLOCK, BATCH] {
            assert!(valid_batch(size, 2 * BATCH as u64));
        }
        for size in [0, BLOCK - 1, 2 * BLOCK, 4 * BLOCK + 1, BATCH + 1] {
            assert!(!valid_batch(size, 2 * BATCH as u64));
        }
        for size in [0, 1, 2 * BLOCK, 4 * BLOCK + 1, BATCH] {
            assert!(valid_batch(size, size as u64));
        }
        assert!(!valid_batch(BATCH + 1, BATCH as u64 + 1));
        assert!(!valid_batch(BLOCK, 1));
    }
    #[test]
    fn single_range_boundaries() {
        assert_eq!(single_range("bytes=-2", 5), Some((3, 5)));
        assert_eq!(single_range("bytes=-100", 5), Some((0, 5)));
        assert_eq!(single_range("bytes=1-100", 5), Some((1, 5)));
        assert_eq!(single_range("bytes=0-", 0), None);
        for invalid in ["bytes=-0", "bytes=5-", "bytes=0-1,3-4", "bytes=4-2"] {
            assert_eq!(single_range(invalid, 5), None);
        }
    }
    #[tokio::test]
    async fn expired_uploads_release_tickets_even_when_cleanup_fails() {
        let cfg: Config = toml::from_str(
            r#"
            [[hosts]]
            alias = "offline"
            [hosts.ssh]
            address = "127.0.0.1"
            port = 1
            user = "fixture"
            identity_file = "/nonexistent"
            known_hosts_file = "/nonexistent"
            [[hosts]]
            alias = "good"
            [hosts.ssh]
            address = "127.0.0.1"
            port = 1
            user = "fixture"
            identity_file = "/nonexistent"
            known_hosts_file = "/nonexistent"
        "#,
        )
        .unwrap();
        let seed_dir = std::env::temp_dir().join(pending_id().unwrap());
        std::fs::create_dir(&seed_dir).unwrap();
        let seed = seed_dir.join("seed");
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&seed)
            .unwrap()
            .write_all(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .unwrap();
        let auth = Auth::new(&crate::auth::AuthConfig {
            principal: "test".into(),
            public_origin: "http://127.0.0.1".into(),
            totp_secret_file: seed,
        })
        .unwrap();
        std::fs::remove_dir_all(seed_dir).unwrap();
        let pool = Arc::new(Pool::new(&cfg).unwrap());
        let state = Transfers::new(Arc::new(auth), Arc::new(cfg), pool);
        let good = || Request {
            host: "good".into(),
            path: "/source".into(),
            direction: Direction::Download,
            local_path: None,
            code: None,
        };
        for _ in 0..32 {
            state
                .issue(Request {
                    host: "offline".into(),
                    path: "/target".into(),
                    direction: Direction::Upload,
                    local_path: None,
                    code: None,
                })
                .unwrap();
        }
        assert!(state.issue(good()).is_err());
        for t in state.entries.lock().unwrap().values() {
            t.gate.try_lock().unwrap().upload = Some((65536, "test".into()));
        }
        let mut backlog = VecDeque::new();
        state
            .cleanup_tick(
                &mut backlog,
                Instant::now() + PENDING + Duration::from_secs(1),
            )
            .await;
        assert_eq!(
            backlog.len(),
            32,
            "offline cleanup must be retained for retry"
        );
        assert_eq!(state.slots.available_permits(), 2);
        assert!(state.issue(good()).is_ok());
    }
}
