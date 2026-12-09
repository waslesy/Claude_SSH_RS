//! Session-scoped authorization windows and one process-wide TOTP consumer.
//!
//! A window belongs to one logical MCP session plus one target host. The TOTP
//! replay floor is deliberately *not* split per session: one six-digit code is
//! consumable exactly once by the whole gateway.

use std::{
    collections::{HashMap, VecDeque},
    io::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::http::StatusCode;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

const STEP_SECS: u64 = 30;
const IDLE: Duration = Duration::from_secs(300);
const YELLOW_IDLE: Duration = Duration::from_secs(60);
const YELLOW_HARD: Duration = Duration::from_secs(600);
const HARD: Duration = Duration::from_secs(1800);
const MAX_WINDOWS: usize = 32;
const FAILURE_PERIOD: Duration = Duration::from_secs(60);
const MAX_FAILURES: usize = 5;
const SETUP_TTL: Duration = Duration::from_secs(600);
pub const PRINCIPAL_HEADER: &str = "x-claude-ssh-principal";
pub const CLIENT_INSTANCE_HEADER: &str = "x-claude-ssh-client-instance";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub principal: String,
    pub public_origin: String,
    pub totp_secret_file: std::path::PathBuf,
}

/// One authorization scope: a logical MCP session and one target host.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Scope {
    pub session: String,
    pub host: String,
}

impl Scope {
    pub fn new(session: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            session: session.into(),
            host: host.into(),
        }
    }
}

pub struct Auth {
    pub principal: String,
    origin: String,
    secret: Mutex<Vec<u8>>,
    secret_file: PathBuf,
    pairings: Mutex<HashMap<String, Pairing>>,
    store: Mutex<Store>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth").finish_non_exhaustive()
    }
}

struct Pairing {
    session: String,
    secret: Vec<u8>,
    expires: Instant,
}

struct Store {
    windows: HashMap<String, Window>,
    last_step: u64,
    failures: VecDeque<Instant>,
    yellow: HashMap<Scope, Active>,
}

struct Window {
    scope: Scope,
    active: Active,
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
        self.active.expires()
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
        self.yellow.retain(|_, w| now < w.expires());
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

/// Replace the seed file in one atomic step, or leave the previous one untouched.
fn write_secret_atomic(path: &Path, secret: &[u8]) -> Result<(), &'static str> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().ok_or("种子文件缺少目录")?;
    if !parent.is_dir() {
        return Err("种子文件目录不存在");
    }
    if path
        .symlink_metadata()
        .is_ok_and(|meta| !meta.is_file())
    {
        return Err("种子文件不是普通文件");
    }
    let name = path
        .file_name()
        .ok_or("种子文件路径无效")?
        .to_string_lossy()
        .into_owned();
    let staged = parent.join(format!(".{name}.{}.tmp", pending_id()?));
    let text = BASE32_NOPAD.encode(secret);
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&staged, path)?;
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&staged);
        return Err("无法写入 TOTP 种子文件");
    }
    Ok(())
}

impl Auth {
    /// `Ok(None)` means no secret is installed yet: red windows stay unavailable
    /// (fail closed) while pairing can still install the first one. Every other
    /// defect in the file is still an error.
    pub fn load(c: &AuthConfig) -> anyhow::Result<Option<Self>> {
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
        let empty = Self::from_secret(
            c.principal.clone(),
            c.public_origin.clone(),
            Vec::new(),
            c.totp_secret_file.clone(),
            counter(),
        );
        use std::io::Read as _;
        // Nonblocking open avoids hanging on an accidental FIFO. Validate the opened inode.
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&c.totp_secret_file)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!(path = %c.totp_secret_file.display(),
                    "TOTP 种子文件不存在；红窗保持关闭，可先完成本地配对");
                return Ok(Some(empty));
            }
            Err(_) => return Err(anyhow::anyhow!("无法打开 TOTP 种子文件")),
        };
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
        if text.trim().is_empty() {
            tracing::warn!(path = %c.totp_secret_file.display(),
                "TOTP 种子文件为空；红窗保持关闭，可先完成本地配对");
            return Ok(Some(empty));
        }
        let secret = BASE32_NOPAD
            .decode(text.trim().as_bytes())
            .map_err(|_| anyhow::anyhow!("TOTP 种子须为无填充大写 Base32"))?;
        anyhow::ensure!(
            (20..=64).contains(&secret.len()),
            "TOTP 种子须为 20–64 字节"
        );
        Ok(Some(Self::from_secret(
            c.principal.clone(),
            c.public_origin.clone(),
            secret,
            c.totp_secret_file.clone(),
            counter(),
        )))
    }

    /// Strict form: an installed secret is required.
    #[cfg(test)]
    pub fn new(c: &AuthConfig) -> anyhow::Result<Self> {
        Ok(Self::load(c)?.expect("missing seed"))
    }

    fn from_secret(
        principal: String,
        origin: String,
        secret: Vec<u8>,
        secret_file: PathBuf,
        startup_step: u64,
    ) -> Self {
        Self {
            principal,
            origin,
            secret: Mutex::new(secret),
            secret_file,
            pairings: Mutex::new(HashMap::new()),
            store: Mutex::new(Store {
                windows: HashMap::new(),
                // Refuse every step that could have been accepted before this startup.
                last_step: startup_step.saturating_add(1),
                failures: VecDeque::new(),
                yellow: HashMap::new(),
            }),
        }
    }

    pub fn installed(&self) -> bool {
        !self.secret.lock().unwrap().is_empty()
    }

    /// Start a local pairing challenge. Returns `(challenge, otpauth secret)` for
    /// the caller to render locally; nothing is persisted yet.
    pub fn begin_pairing(&self, session: &str) -> Result<(String, String), &'static str> {
        if session.is_empty() {
            return Err("需要已认证的逻辑会话");
        }
        if self.installed() {
            return Err("TOTP 已配置");
        }
        self.expire_pairings();
        let mut secret = [0; 20];
        getrandom::fill(&mut secret).map_err(|_| "无法生成配对密钥")?;
        let challenge = pending_id()?;
        self.pairings.lock().unwrap().insert(
            challenge.clone(),
            Pairing {
                session: session.to_owned(),
                secret: secret.to_vec(),
                expires: Instant::now() + SETUP_TTL,
            },
        );
        Ok((challenge, BASE32_NOPAD.encode(&secret)))
    }

    fn expire_pairings(&self) {
        self.pairings
            .lock()
            .unwrap()
            .retain(|_, pending| pending.expires > Instant::now());
    }

    /// Base32 seed for the local pairing page. Only the unguessable challenge and
    /// the short TTL protect it, so the page must never be cached or logged.
    pub fn pairing_secret(&self, challenge: &str) -> Option<(String, u64)> {
        self.expire_pairings();
        let pairings = self.pairings.lock().unwrap();
        let pending = pairings.get(challenge)?;
        let ttl = pending
            .expires
            .saturating_duration_since(Instant::now())
            .as_secs();
        Some((BASE32_NOPAD.encode(&pending.secret), ttl))
    }

    /// Verify the pending challenge, then persist and activate the new seed.
    /// A rejected code or a failed write leaves the installed seed untouched.
    pub fn finish_pairing(
        &self,
        session: &str,
        challenge: &str,
        code: &str,
    ) -> Result<(), &'static str> {
        if session.is_empty() {
            return Err("需要已认证的逻辑会话");
        }
        self.expire_pairings();
        let pending = {
            let pairings = self.pairings.lock().unwrap();
            let pending = pairings.get(challenge).ok_or("配对已过期或不存在")?;
            if pending.session != session {
                return Err("配对不属于当前会话");
            }
            (pending.secret.clone(), pending.expires)
        };
        if pending.1 <= Instant::now() {
            self.pairings.lock().unwrap().remove(challenge);
            return Err("配对已过期或不存在");
        }
        let mut accepted = None;
        for step in counter().saturating_sub(1)..=counter().saturating_add(1) {
            if bool::from(
                format!("{:06}", code_for(&pending.0, step))
                    .as_bytes()
                    .ct_eq(code.as_bytes()),
            ) {
                accepted = Some(step);
            }
        }
        let step = accepted.ok_or("totp_rejected")?;
        {
            let mut store = self.store.lock().unwrap();
            store
                .consume(&pending.0, Instant::now(), step, code)
                .map_err(|status| {
                    if status == StatusCode::TOO_MANY_REQUESTS {
                        "totp_rate_limited"
                    } else {
                        "totp_rejected"
                    }
                })?;
        }
        write_secret_atomic(&self.secret_file, &pending.0)?;
        *self.secret.lock().unwrap() = pending.0;
        self.pairings.lock().unwrap().remove(challenge);
        tracing::info!("TOTP seed paired and installed");
        Ok(())
    }

    pub fn open_window(
        &self,
        scope: Scope,
        summary: String,
        code: &str,
    ) -> Result<serde_json::Value, &'static str> {
        if summary.trim().is_empty() || summary.len() > 512 || summary.chars().any(char::is_control)
        {
            return Err("请提供 1–512 字节、不含控制字符的动作与回退摘要");
        }
        let secret = self.secret.lock().unwrap().clone();
        if secret.is_empty() {
            return Err("totp_not_configured");
        }
        let id = pending_id()?;
        let mut store = self.store.lock().unwrap();
        let now = Instant::now();
        store.prune(now);
        if store.windows.len() >= MAX_WINDOWS && !store.windows.values().any(|w| w.scope == scope) {
            return Err("授权窗口已达上限，请先关闭不再使用的窗口");
        }
        store.consume(&secret, now, counter(), code).map_err(|status| {
            if status == StatusCode::TOO_MANY_REQUESTS {
                "totp_rate_limited"
            } else {
                "totp_rejected"
            }
        })?;
        tracing::info!(host = %scope.host, session = %scope.session, "red window approved");
        store.windows.retain(|_, window| window.scope != scope);
        let response = serde_json::json!({
            "state": "active",
            "host": scope.host,
            "remaining_seconds": IDLE.as_secs(),
        });
        store.windows.insert(id, Window { scope, active: Active::new(now) });
        Ok(response)
    }

    pub fn yellow(&self, scope: &Scope, confirm: bool) -> bool {
        self.yellow_at(scope, confirm, Instant::now)
    }

    fn yellow_at(&self, scope: &Scope, confirm: bool, clock: impl FnOnce() -> Instant) -> bool {
        let mut store = self.store.lock().unwrap();
        let now = clock();
        store.prune(now);
        if store.windows.values().any(|window| &window.scope == scope)
            || store.yellow.contains_key(scope)
        {
            return true;
        }
        if confirm && store.yellow.len() < MAX_WINDOWS {
            store.yellow.insert(
                scope.clone(),
                Active {
                    idle_until: now + YELLOW_IDLE,
                    hard_until: now + YELLOW_HARD,
                },
            );
            return true;
        }
        false
    }

    /// Remaining seconds in this session's red and yellow window for one host.
    pub fn remaining(&self, session: &str, host: &str) -> (u64, u64) {
        let mut store = self.store.lock().unwrap();
        let now = Instant::now();
        store.prune(now);
        let seconds = |active: &Active| {
            active
                .expires()
                .saturating_duration_since(now)
                .as_nanos()
                .div_ceil(1_000_000_000) as u64
        };
        let scope = Scope::new(session, host);
        (
            store
                .windows
                .values()
                .find(|w| w.scope == scope)
                .map_or(0, |w| seconds(&w.active)),
            store.yellow.get(&scope).map_or(0, seconds),
        )
    }

    #[cfg(test)]
    pub fn close_scope(&self, scope: &Scope) {
        let mut store = self.store.lock().unwrap();
        store.windows.retain(|_, window| &window.scope != scope);
        store.yellow.remove(scope);
    }

    pub async fn send_yellow_go(
        &self,
        scope: &Scope,
        pipe: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Result<(), &'static str> {
        std::future::poll_fn(|cx| {
            use std::{pin::Pin, task::Poll};
            let mut store = self.store.lock().unwrap();
            let now = Instant::now();
            store.prune(now);
            let live = store.windows.values().any(|w| &w.scope == scope)
                || store.yellow.contains_key(scope);
            if !live {
                return Poll::Ready(Err("yellow_confirmation_required"));
            }
            match Pin::new(&mut *pipe).poll_write(cx, &[1]) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(1)) => {
                    if let Some(window) = store.yellow.get_mut(scope) {
                        window.idle_until = now + YELLOW_IDLE;
                    }
                    Poll::Ready(Ok(()))
                }
                _ => Poll::Ready(Err("ssh_stream_closed")),
            }
        })
        .await
    }

    pub fn active_window_id(&self, session: &str, host: &str) -> Option<String> {
        let mut store = self.store.lock().unwrap();
        store.prune(Instant::now());
        let scope = Scope::new(session, host);
        store
            .windows
            .iter()
            .find(|(_, window)| window.scope == scope)
            .map(|(id, _)| id.clone())
    }

    #[cfg(test)]
    fn status_at(&self, id: &str, clock: impl FnOnce() -> Instant) -> serde_json::Value {
        let mut store = self.store.lock().unwrap();
        let now = clock();
        store.prune(now);
        let Some(w) = store.windows.get(id) else {
            return serde_json::json!({"state":"closed_or_expired"});
        };
        let remaining = w.expiry().duration_since(now);
        serde_json::json!({"state": "active", "host":w.scope.host,
            "remaining_seconds":remaining.as_nanos().div_ceil(1_000_000_000) as u64})
    }

    #[cfg(test)]
    pub fn close(&self, id: &str) {
        if let Some(w) = self.store.lock().unwrap().windows.remove(id) {
            tracing::info!(host = %w.scope.host, "red window closed");
        }
    }

    pub fn is_active(&self, id: &str, session: &str, host: &str) -> bool {
        let mut store = self.store.lock().unwrap();
        store.prune(Instant::now());
        store
            .windows
            .get(id)
            .is_some_and(|w| w.scope.session == session && w.scope.host == host)
    }

    /// Check again at dispatch; an error from the launcher does not refresh the window.
    pub fn dispatch<T>(
        &self,
        id: &str,
        session: &str,
        host: &str,
        launch: impl FnOnce() -> std::io::Result<T>,
    ) -> Result<T, &'static str> {
        self.dispatch_at(id, session, host, Instant::now, launch)
    }

    pub async fn send_go(
        &self,
        id: &str,
        session: &str,
        host: &str,
        pipe: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Result<(), &'static str> {
        use std::{future::poll_fn, io, pin::Pin, task::Poll};
        poll_fn(|cx| {
            let mut pending = false;
            let result = self.dispatch(id, session, host, || {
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
        session: &str,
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
            .filter(|w| w.scope.session == session && w.scope.host == host)
            .map(|w| &mut w.active)
            .ok_or("red_window_required")?;
        let task = launch().map_err(|_| "ssh_launch_failed")?;
        active.idle_until = (now + IDLE).min(active.hard_until);
        tracing::info!(%host, "red task dispatched");
        Ok(task)
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Transfer tickets keep their own grant; the TOTP floor is still shared.
    pub fn consume_code(&self, code: &str) -> Result<(), StatusCode> {
        let secret = self.secret.lock().unwrap().clone();
        if secret.is_empty() {
            return Err(StatusCode::FORBIDDEN);
        }
        self.store
            .lock()
            .unwrap()
            .consume(&secret, Instant::now(), counter(), code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"12345678901234567890";

    fn auth() -> Auth {
        Auth::from_secret(
            "owner".into(),
            String::new(),
            KEY.to_vec(),
            PathBuf::from("/nonexistent/seed"),
            0,
        )
    }

    fn seeded(startup_step: u64) -> Auth {
        Auth::from_secret(
            "owner".into(),
            String::new(),
            KEY.to_vec(),
            PathBuf::from("/nonexistent/seed"),
            startup_step,
        )
    }

    #[test]
    fn direct_verification_opens_only_one_session_and_host_window() {
        let a = seeded(0);
        let code = format!("{:06}", code_for(KEY, counter()));
        let open = |session: &str, host: &str, code: &str| {
            a.open_window(Scope::new(session, host), "test".into(), code)
        };
        assert!(open("s1", "host", "invalid").is_err());
        assert!(a.store.lock().unwrap().windows.is_empty());
        assert!(open("s1", "host", &code).unwrap()["state"] == "active");
        let id = a.active_window_id("s1", "host").unwrap();
        // Same session, same host: reusable. Any other pair starts at zero.
        assert!(a.is_active(&id, "s1", "host"));
        assert!(a.active_window_id("s1", "other").is_none());
        assert!(a.active_window_id("s2", "host").is_none());
        assert!(!a.is_active(&id, "s2", "host"));
        assert!(!a.is_active(&id, "s1", "other"));
        assert_eq!(a.remaining("s1", "host"), (300, 0));
        assert_eq!(a.remaining("s2", "host"), (0, 0));
        // One code is consumed once for the whole process, across sessions.
        assert!(open("s2", "host", &code).is_err());
        assert_eq!(a.store.lock().unwrap().windows.len(), 1);
        a.close(&id);
        assert!(a.active_window_id("s1", "host").is_none());
        assert!(a.dispatch(&id, "s1", "host", || Ok(())).is_err());
    }

    #[test]
    fn rfc6238_sha1_vector_and_startup_replay_floor() {
        assert_eq!(code_for(KEY, 1), 287082);
        let a = seeded(99);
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
        let a = seeded(10);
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

    #[tokio::test]
    async fn yellow_dispatch_requires_a_live_grant_for_the_same_session_and_host() {
        let auth = auth();
        let mine = Scope::new("a", "host");
        let mut bytes = Vec::new();
        assert!(auth.yellow(&mine, true));
        assert_eq!(
            auth.send_yellow_go(&Scope::new("b", "host"), &mut bytes).await,
            Err("yellow_confirmation_required")
        );
        assert!(bytes.is_empty());
        assert_eq!(auth.send_yellow_go(&mine, &mut bytes).await, Ok(()));
        auth.close_scope(&mine);
        assert_eq!(
            auth.send_yellow_go(&mine, &mut bytes).await,
            Err("yellow_confirmation_required")
        );
        assert_eq!(bytes, [1]);
    }

    #[test]
    fn yellow_windows_do_not_leak_between_clients() {
        let auth = auth();
        assert!(auth.yellow(&Scope::new("pc", "host"), true));
        assert_eq!(auth.remaining("pc", "host"), (0, 60));
        assert_eq!(auth.remaining("phone", "host"), (0, 0));
        assert!(!auth.yellow(&Scope::new("phone", "host"), false));
        assert_eq!(auth.remaining("phone", "host"), (0, 0));
        // A red window in one session does not authorize the yellow path of another.
        let code = format!("{:06}", code_for(KEY, counter()));
        let opened = auth.open_window(Scope::new("pc", "other"), "test".into(), &code);
        assert!(opened.is_ok());
        assert!(!auth.yellow(&Scope::new("phone", "other"), false));
    }

    #[tokio::test]
    async fn yellow_dispatch_slides_idle_but_preserves_hard_expiry() {
        let auth = auth();
        for remaining in [1, 30, 120, 599] {
            let now = Instant::now();
            let hard_until = now + Duration::from_secs(remaining);
            let scope = Scope::new("host", "host");
            auth.store.lock().unwrap().yellow.insert(scope.clone(), Active {
                idle_until: now + Duration::from_secs(1),
                hard_until,
            });
            auth.send_yellow_go(&scope, &mut Vec::new()).await.unwrap();
            let store = auth.store.lock().unwrap();
            let window = &store.yellow[&scope];
            assert!(window.idle_until >= now + YELLOW_IDLE);
            assert_eq!(window.hard_until, hard_until);
            assert_eq!(window.expires(), window.idle_until.min(hard_until));
        }
    }

    #[test]
    fn yellow_is_scope_bound_and_does_not_extend_either_window() {
        let auth = auth();
        let now = Instant::now();
        let yellow = |session: &str, confirm, sec| {
            auth.yellow_at(&Scope::new(session, "a"), confirm, || now + Duration::from_secs(sec))
        };
        assert!(!yellow("s", false, 0));
        assert!(yellow("s", true, 0));
        assert!(!yellow("t", false, 1));
        assert!(!auth.is_active("a", "s", "a"));
        assert!(yellow("s", true, 59));
        assert!(!yellow("s", false, 60));
        auth.store.lock().unwrap().windows.insert(
            "red".into(),
            Window { scope: Scope::new("t", "a"), active: Active::new(now) },
        );
        assert!(yellow("t", false, 299));
        assert!(!yellow("s", false, 299));
        assert!(!yellow("t", false, 300));
        assert!(yellow("s", true, 300));
        auth.close_scope(&Scope::new("s", "a"));
        assert!(!yellow("s", false, 300));
    }

    #[test]
    fn dispatch_checks_scope_and_idle_and_never_extends_hard_cap() {
        let a = seeded(99);
        let now = Instant::now();
        let dispatch = |sec, session| {
            a.dispatch_at("id", session, "local", || now + Duration::from_secs(sec), || Ok(()))
        };
        let install = || {
            a.store.lock().unwrap().windows.insert(
                "id".into(),
                Window {
                    scope: Scope::new("pc", "local"),
                    active: Active::new(now),
                },
            );
        };
        install();
        assert_eq!(dispatch(299, "pc"), Ok(()));
        install();
        assert_eq!(dispatch(299, "phone"), Err("red_window_required"));
        assert_eq!(
            a.dispatch_at("id", "pc", "local", || now + Duration::from_secs(299), || {
                Err::<(), _>(std::io::Error::other("spawn"))
            }),
            Err("ssh_launch_failed")
        );
        install();
        assert_eq!(dispatch(240, "pc"), Ok(()));
        let status = |sec| a.status_at("id", || now + Duration::from_secs(sec));
        assert_eq!(status(480)["remaining_seconds"], 60);
        assert_eq!(status(539)["remaining_seconds"], 1);
        install();
        for sec in [299, 598, 897, 1196, 1495, 1740, 1799] {
            assert_eq!(dispatch(sec, "pc"), Ok(()));
        }
        assert_eq!(status(1799)["remaining_seconds"], 1);
        assert_eq!(dispatch(1800, "pc"), Err("red_window_required"));
    }

    #[test]
    fn pairing_installs_once_and_refuses_when_configured() {
        let dir = std::env::temp_dir().join(format!("claude-ssh-pair-{}", pending_id().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let seed = dir.join("totp.base32");
        let a = Auth::from_secret(String::new(), String::new(), Vec::new(), seed.clone(), 0);
        let (challenge, secret) = a.begin_pairing("s1").unwrap();
        assert!(!a.installed());
        assert!(!seed.exists(), "pairing must not touch the file before verify");
        // Another session cannot finish someone else's challenge.
        assert!(a.finish_pairing("s2", &challenge, "000000").is_err());
        let raw = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
        let code = format!("{:06}", code_for(&raw, counter()));
        assert_eq!(a.finish_pairing("s1", &challenge, code.as_str()), Ok(()));
        assert!(a.installed());
        let stored = std::fs::read_to_string(&seed).unwrap();
        assert_eq!(stored.trim(), secret);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(seed.metadata().unwrap().mode() & 0o077, 0);
        assert!(!dir.read_dir().unwrap().any(|e| {
            e.unwrap().file_name().to_string_lossy().starts_with(".totp.base32")
        }));
        // Re-pairing after install is refused without touching the seed.
        assert_eq!(a.begin_pairing("s1"), Err("TOTP 已配置"));
        assert_eq!(std::fs::read_to_string(&seed).unwrap(), stored);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rejected_pairing_code_keeps_the_previous_seed() {
        let dir = std::env::temp_dir().join(format!("claude-ssh-pair-{}", pending_id().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let seed = dir.join("totp.base32");
        std::fs::write(&seed, format!("{}\n", BASE32_NOPAD.encode(KEY))).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::read_to_string(&seed).unwrap();
        let a = Auth::from_secret(String::new(), String::new(), Vec::new(), seed.clone(), 0);
        let (challenge, _) = a.begin_pairing("s1").unwrap();
        assert!(a.finish_pairing("s1", &challenge, "000000").is_err());
        assert_eq!(std::fs::read_to_string(&seed).unwrap(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
