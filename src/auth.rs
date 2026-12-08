//! Process-local red windows and a single TOTP consumer for this gateway identity.

use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

const STEP_SECS: u64 = 30;
const PENDING: Duration = Duration::from_secs(600);
const IDLE: Duration = Duration::from_secs(300);
const HARD: Duration = Duration::from_secs(1800);
const MAX_WINDOWS: usize = 32;
const FAILURE_PERIOD: Duration = Duration::from_secs(60);
const MAX_FAILURES: usize = 5;
pub const PRINCIPAL_HEADER: &str = "x-claude-ssh-principal";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub principal: String,
    pub public_origin: String,
    pub totp_secret_file: std::path::PathBuf,
}

pub struct Auth {
    pub principal: String,
    origin: String,
    secret: Vec<u8>,
    store: Mutex<Store>,
}
impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth").finish_non_exhaustive()
    }
}

struct Store {
    windows: HashMap<String, Window>,
    last_step: u64,
    failures: VecDeque<Instant>,
}
struct Window {
    browser_key: Option<String>,
    host: String,
    summary: String,
    pending_until: Instant,
    active: Option<Active>,
}
struct Active {
    idle_until: Instant,
    hard_until: Instant,
}
impl Active {
    fn new(now: Instant) -> Self {
        Self {
            idle_until: now + IDLE,
            hard_until: now + HARD,
        }
    }
    fn expires(&self) -> Instant {
        self.idle_until.min(self.hard_until)
    }
}
impl Window {
    fn expiry(&self) -> Instant {
        self.active
            .as_ref()
            .map_or(self.pending_until, Active::expires)
    }
}
fn counter() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / STEP_SECS
}
pub(crate) fn pending_id() -> Result<String, &'static str> {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).map_err(|_| "无法生成授权随机数")?;
    Ok(HEXLOWER.encode(&bytes))
}
fn code_for(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts arbitrary key lengths");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let start = (hash[19] & 15) as usize;
    (u32::from_be_bytes(hash[start..start + 4].try_into().unwrap()) & 0x7fff_ffff) % 1_000_000
}
impl Store {
    fn prune(&mut self, now: Instant) {
        self.windows.retain(|_, w| now < w.expiry());
    }
    fn consume(
        &mut self,
        secret: &[u8],
        now: Instant,
        step: u64,
        input: &str,
    ) -> Result<(), StatusCode> {
        while self
            .failures
            .front()
            .is_some_and(|t| now.duration_since(*t) >= FAILURE_PERIOD)
        {
            self.failures.pop_front();
        }
        if self.failures.len() >= MAX_FAILURES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let mut accepted = None;
        for s in step.saturating_sub(1)..=step.saturating_add(1) {
            let rendered = format!("{:06}", code_for(secret, s));
            if bool::from(rendered.as_bytes().ct_eq(input.as_bytes())) {
                // Use the greatest matching step, including when adjacent codes collide.
                accepted = Some(s);
            }
        }
        match accepted {
            Some(s) if s > self.last_step => {
                self.last_step = s;
                Ok(())
            }
            _ => {
                self.failures.push_back(now);
                Err(StatusCode::FORBIDDEN)
            }
        }
    }
}

impl Auth {
    pub fn new(c: &AuthConfig) -> anyhow::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let origin: axum::http::Uri = c
            .public_origin
            .parse()
            .map_err(|_| anyhow::anyhow!("auth.public_origin 无效"))?;
        let authority = origin
            .authority()
            .ok_or_else(|| anyhow::anyhow!("auth.public_origin 缺少主机"))?;
        let loopback = matches!(authority.host(), "127.0.0.1" | "[::1]");
        anyhow::ensure!(
            (origin.scheme_str() == Some("https")
                || origin.scheme_str() == Some("http") && loopback)
                && !authority.as_str().contains('@')
                && c.public_origin
                    == format!("{}://{authority}", origin.scheme_str().unwrap_or_default()),
            "auth.public_origin 只接受 HTTPS origin，回环测试可用 HTTP；不要加路径或尾斜杠"
        );
        anyhow::ensure!(
            !c.principal.is_empty()
                && c.principal.len() <= 64
                && c.principal
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "无效 auth.principal"
        );
        anyhow::ensure!(
            c.totp_secret_file.is_absolute(),
            "TOTP 种子必须来自绝对路径"
        );
        use std::io::Read as _;
        // Nonblocking open avoids hanging on an accidental FIFO. Validate the opened inode.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&c.totp_secret_file)
            .map_err(|_| anyhow::anyhow!("无法打开 TOTP 种子文件"))?;
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.is_file() && meta.mode() & 0o077 == 0,
            "TOTP 种子须为普通文件，且组与其他用户无权限"
        );
        let mut text = String::new();
        file.take(129)
            .read_to_string(&mut text)
            .map_err(|_| anyhow::anyhow!("无法读取 TOTP 种子文件"))?;
        anyhow::ensure!(text.len() <= 128, "TOTP 种子文件过长");
        let secret = BASE32_NOPAD
            .decode(text.trim().as_bytes())
            .map_err(|_| anyhow::anyhow!("TOTP 种子须为无填充大写 Base32"))?;
        anyhow::ensure!(
            (20..=64).contains(&secret.len()),
            "TOTP 种子须为 20–64 字节"
        );
        Ok(Self::from_secret(
            c.principal.clone(),
            c.public_origin.clone(),
            secret,
            counter(),
        ))
    }
    fn from_secret(principal: String, origin: String, secret: Vec<u8>, startup_step: u64) -> Self {
        Self {
            principal,
            origin,
            secret,
            store: Mutex::new(Store {
                windows: HashMap::new(),
                // Refuse every step that could have been accepted before this startup.
                last_step: startup_step.saturating_add(1),
                failures: VecDeque::new(),
            }),
        }
    }
    pub fn request(
        &self,
        host: String,
        summary: String,
    ) -> Result<serde_json::Value, &'static str> {
        self.open_window(host, summary, None)
    }
    pub fn open_window(
        &self,
        host: String,
        summary: String,
        code: Option<&str>,
    ) -> Result<serde_json::Value, &'static str> {
        if summary.trim().is_empty() || summary.len() > 512 || summary.chars().any(char::is_control)
        {
            return Err("请提供 1–512 字节、不含控制字符的动作与回退摘要");
        }
        let id = pending_id()?;
        let key = if code.is_none() { Some(pending_id()?) } else { None };
        let mut store = self.store.lock().unwrap();
        let now = Instant::now();
        store.prune(now);
        if store.windows.len() >= MAX_WINDOWS {
            return Err("授权窗口已达上限，请先关闭不再使用的窗口");
        }
        let active = if let Some(code) = code {
            store.consume(&self.secret, now, counter(), code).map_err(|status| {
                if status == StatusCode::TOO_MANY_REQUESTS { "totp_rate_limited" } else { "totp_rejected" }
            })?;
            tracing::info!(%host, "red window approved");
            Some(Active::new(now))
        } else {
            tracing::info!(%host, "red window requested");
            None
        };
        store.windows.insert(
            id.clone(),
            Window {
                browser_key: key.clone(),
                host,
                summary,
                pending_until: now + PENDING,
                active,
            },
        );
        let Some(key) = key else {
            return Ok(serde_json::json!({"state":"active","window_id":id,"remaining_seconds":IDLE.as_secs(),"remaining_ms":IDLE.as_millis()}));
        };
        Ok(
            serde_json::json!({"state":"pending", "window_id":id, "url":format!("{}/approve/{key}", self.origin), "request_ttl_seconds":PENDING.as_secs()}),
        )
    }
    pub fn status(&self, id: &str) -> serde_json::Value {
        self.status_at(id, Instant::now)
    }
    fn status_at(&self, id: &str, clock: impl FnOnce() -> Instant) -> serde_json::Value {
        let mut store = self.store.lock().unwrap();
        let now = clock();
        store.prune(now);
        let Some(w) = store.windows.get(id) else {
            return serde_json::json!({"state":"closed_or_expired"});
        };
        let remaining = w.expiry().duration_since(now);
        serde_json::json!({"state": if w.active.is_some() {"active"} else {"pending"}, "host":w.host,
            "remaining_seconds":remaining.as_nanos().div_ceil(1_000_000_000) as u64,
            "remaining_ms":remaining.as_millis()})
    }
    pub fn close(&self, id: &str) {
        if let Some(w) = self.store.lock().unwrap().windows.remove(id) {
            tracing::info!(host = %w.host, "red window closed");
        }
    }
    pub fn is_active(&self, id: &str, host: &str) -> bool {
        let mut store = self.store.lock().unwrap();
        store.prune(Instant::now());
        store
            .windows
            .get(id)
            .is_some_and(|w| w.host == host && w.active.is_some())
    }
    /// Check again at dispatch; an error from the launcher does not refresh the window.
    pub fn dispatch<T>(
        &self,
        id: &str,
        host: &str,
        launch: impl FnOnce() -> std::io::Result<T>,
    ) -> Result<T, &'static str> {
        self.dispatch_at(id, host, Instant::now, launch)
    }
    pub async fn send_go(
        &self,
        id: &str,
        host: &str,
        pipe: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Result<(), &'static str> {
        use std::{future::poll_fn, io, pin::Pin, task::Poll};
        poll_fn(|cx| {
            let mut pending = false;
            let result = self.dispatch(id, host, || {
                match Pin::new(&mut *pipe).poll_write(cx, &[1]) {
                    Poll::Pending => {
                        pending = true;
                        Err(io::Error::from(io::ErrorKind::WouldBlock))
                    }
                    Poll::Ready(Ok(1)) => Ok(()),
                    _ => Err(io::Error::other("SSH stdin closed")),
                }
            });
            if pending {
                Poll::Pending
            } else {
                Poll::Ready(result)
            }
        })
        .await
    }
    fn dispatch_at<T>(
        &self,
        id: &str,
        host: &str,
        clock: impl FnOnce() -> Instant,
        launch: impl FnOnce() -> std::io::Result<T>,
    ) -> Result<T, &'static str> {
        let mut store = self.store.lock().unwrap();
        let now = clock();
        store.prune(now);
        let active = store
            .windows
            .get_mut(id)
            .filter(|w| w.host == host)
            .and_then(|w| w.active.as_mut())
            .ok_or("red_window_required")?;
        let task = launch().map_err(|_| "ssh_launch_failed")?;
        active.idle_until = (now + IDLE).min(active.hard_until);
        tracing::info!(%host, "red task dispatched");
        Ok(task)
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn consume_code(&self, code: &str) -> Result<(), StatusCode> {
        self.store
            .lock()
            .unwrap()
            .consume(&self.secret, Instant::now(), counter(), code)
    }
    fn approve(&self, key: &str, code: &str) -> Result<(), StatusCode> {
        let mut store = self.store.lock().unwrap();
        let now = Instant::now();
        store.prune(now);
        let id = store
            .windows
            .iter()
            .find(|(_, w)| w.browser_key.as_deref() == Some(key))
            .map(|(id, _)| id.clone())
            .ok_or(StatusCode::NOT_FOUND)?;
        store.consume(&self.secret, now, counter(), code)?;
        let w = store.windows.get_mut(&id).unwrap();
        w.browser_key = None;
        w.active = Some(Active::new(now));
        tracing::info!(host = %w.host, "red window approved");
        Ok(())
    }
}

pub fn routes(auth: std::sync::Arc<Auth>) -> Router {
    Router::new()
        .route("/approve/{key}", get(form).post(submit))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(auth)
}

async fn form(State(auth): State<std::sync::Arc<Auth>>, Path(key): Path<String>) -> Response {
    let mut store = auth.store.lock().unwrap();
    store.prune(Instant::now());
    let window = store
        .windows
        .values()
        .find(|w| w.browser_key.as_deref() == Some(&key));
    match window {
        Some(w) => {
            let mut body = String::from("<h1>确认 SSH 红灯窗口</h1><p>主机：");
            escape(&w.host, &mut body);
            body.push_str("</p><p>动作与回退：");
            escape(&w.summary, &mut body);
            body.push_str(r#"</p><form method="post"><label>六位动态码 <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><p>空闲 5 分钟关闭，开窗后最多 30 分钟。</p><button>确认开窗</button></form><p>确认只开窗，不执行任何历史请求。</p>"#);
            html(StatusCode::OK, &body)
        }
        None => html(StatusCode::NOT_FOUND, "链接已失效。"),
    }
}
#[derive(serde::Deserialize)]
struct Approval {
    code: String,
}
async fn submit(
    State(auth): State<std::sync::Arc<Auth>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Approval>,
) -> Response {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(auth.origin.as_str()) {
        return html(StatusCode::FORBIDDEN, "来源不匹配，请从原链接打开。 ");
    }
    match auth.approve(&key, f.code.trim()) {
        Ok(()) => html(StatusCode::OK, "红灯窗口已开启，请回到原对话。"),
        Err(StatusCode::FORBIDDEN) => html(
            StatusCode::FORBIDDEN,
            "动态码不正确、已过期或已用过。请确认验证器里选的是本候选条目（不是生产条目），等下一枚码再试。",
        ),
        Err(StatusCode::TOO_MANY_REQUESTS) => html(
            StatusCode::TOO_MANY_REQUESTS,
            "动态码错误次数过多，请等满一分钟后重试。",
        ),
        Err(_) => html(
            StatusCode::NOT_FOUND,
            "审批链接已失效，请回到原对话重新申请。",
        ),
    }
}
fn html(status: StatusCode, body: &str) -> Response {
    (
        status,
        [("cache-control", "no-store"), ("referrer-policy", "same-origin"),
         ("content-security-policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
         ("x-content-type-options", "nosniff")],
        Html(format!("<!doctype html><html lang=zh><meta charset=utf-8><meta name=viewport content=\"width=device-width, initial-scale=1\"><title>Claude-SSH 授权</title><body>{body}</body></html>")),
    ).into_response()
}
fn escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => {
                let _ = out.write_char(c);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn direct_verification_opens_only_one_host_window() {
        let a = Auth::from_secret("owner".into(), String::new(), KEY.to_vec(), 0);
        let code = format!("{:06}", code_for(KEY, counter()));
        let open = |code: &str| a.open_window("host".into(), "test".into(), Some(code));
        assert!(open("invalid").is_err());
        assert!(a.store.lock().unwrap().windows.is_empty());
        let result = open(&code).unwrap();
        let id = result["window_id"].as_str().unwrap();
        assert_eq!(result["state"], "active");
        assert!(a.is_active(id, "host"));
        assert!(!a.is_active(id, "other"));
        assert!(open(&code).is_err());
        assert_eq!(a.store.lock().unwrap().windows.len(), 1);
    }

    #[test]
    fn rfc6238_sha1_vector_and_startup_replay_floor() {
        assert_eq!(code_for(KEY, 1), 287082);
        let a = Auth::from_secret("owner".into(), String::new(), KEY.to_vec(), 99);
        let now = Instant::now();
        let mut store = a.store.lock().unwrap();
        assert_eq!(
            store.consume(KEY, now, 100, &format!("{:06}", code_for(KEY, 100))),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            store.consume(KEY, now, 100, &format!("{:06}", code_for(KEY, 101))),
            Ok(())
        );
        assert_eq!(
            store.consume(KEY, now, 101, &format!("{:06}", code_for(KEY, 101))),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            store.consume(KEY, now, 99, &format!("{:06}", code_for(KEY, 99))),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn concurrent_consumption_and_rate_limit_are_shared() {
        let a = Auth::from_secret("owner".into(), String::new(), KEY.to_vec(), 10);
        let now = Instant::now();
        let code = format!("{:06}", code_for(KEY, 12));
        std::thread::scope(|s| {
            let first = s.spawn(|| a.store.lock().unwrap().consume(KEY, now, 12, &code));
            let second = s.spawn(|| a.store.lock().unwrap().consume(KEY, now, 12, &code));
            assert_ne!(
                first.join().unwrap().is_ok(),
                second.join().unwrap().is_ok()
            );
        });
        let mut store = a.store.lock().unwrap();
        for _ in 1..MAX_FAILURES {
            assert_eq!(
                store.consume(KEY, now, 12, "------"),
                Err(StatusCode::FORBIDDEN)
            );
        }
        assert_eq!(
            store.consume(KEY, now, 13, &format!("{:06}", code_for(KEY, 13))),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            store.consume(
                KEY,
                now + FAILURE_PERIOD,
                13,
                &format!("{:06}", code_for(KEY, 13))
            ),
            Ok(())
        );
    }

    #[test]
    fn dispatch_checks_host_and_idle_and_never_extends_hard_cap() {
        let a = Auth::from_secret("owner".into(), String::new(), KEY.to_vec(), 99);
        let now = Instant::now();
        let dispatch =
            |sec, host| a.dispatch_at("id", host, || now + Duration::from_secs(sec), || Ok(()));
        let install = || {
            a.store.lock().unwrap().windows.insert(
                "id".into(),
                Window {
                    browser_key: None,
                    host: "local".into(),
                    summary: String::new(),
                    pending_until: now,
                    active: Some(Active::new(now)),
                },
            );
        };
        install();
        assert_eq!(dispatch(299, "other"), Err("red_window_required"));
        assert_eq!(
            a.dispatch_at(
                "id",
                "local",
                || now + Duration::from_secs(299),
                || Err::<(), _>(std::io::Error::other("spawn"))
            ),
            Err("ssh_launch_failed")
        );
        assert_eq!(dispatch(300, "local"), Err("red_window_required"));
        install();
        assert_eq!(dispatch(240, "local"), Ok(()));
        let status = |sec| a.status_at("id", || now + Duration::from_secs(sec));
        assert_eq!(status(480)["remaining_seconds"], 60);
        assert_eq!(status(480)["remaining_ms"], 60_000);
        assert_eq!(status(539)["remaining_ms"], 1_000);
        std::thread::scope(|s| {
            let first = s.spawn(|| dispatch(540, "local"));
            let second = s.spawn(|| dispatch(540, "local"));
            assert_eq!(first.join().unwrap(), Err("red_window_required"));
            assert_eq!(second.join().unwrap(), Err("red_window_required"));
        });
        install();
        for sec in [299, 598, 897, 1196, 1495, 1740, 1799] {
            assert_eq!(dispatch(sec, "local"), Ok(()));
        }
        assert_eq!(status(1799)["remaining_ms"], 1_000);
        assert_eq!(dispatch(1800, "local"), Err("red_window_required"));
    }
}
