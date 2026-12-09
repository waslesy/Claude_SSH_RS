//! Synchronous managed execution. The SSH channel carries a fixed launcher; stdin carries argv/source.
use std::{io, process::Stdio, time::Duration};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
    time::{Instant, timeout_at},
};

use crate::{
    auth::Auth,
    config::{GreenScripts, SshConfig},
    pool::Pool,
    ssh,
};

#[path = "progress.rs"]
mod progress;

const PREVIEW: usize = 6 * 1024; // Per stream, measured in original bytes.
const MAX_SOURCE: usize = 64 * 1024;
const RETURN_MARGIN_MS: u64 = 1800;

#[derive(Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    Js,
    Shell,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub host: String,
    #[serde(default)]
    #[schemars(description = "仅当服务端把该操作判为黄色、且用户已明确确认后设为 true。")]
    pub confirm_yellow: bool,
    #[schemars(skip)]
    pub(crate) window_id: Option<String>,
    #[schemars(description = "字面量参数向量，程序名放第一个元素。")]
    pub argv: Option<Vec<String>>,
    #[schemars(description = "配合 source：shell 用 /bin/sh，python 用 Python 3，js 用 Node.js。")]
    pub language: Option<Language>,
    #[schemars(description = "脚本源码，与 language 成对使用；上限 64 KiB。")]
    pub source: Option<String>,
    #[schemars(description = "远端绝对工作目录；默认登录目录。")]
    pub cwd: Option<String>,
    #[schemars(description = "毫秒；默认 30000，范围 3000–300000。")]
    pub timeout_ms: Option<u64>,
}

struct Task {
    deadline: Instant,
    input: Vec<u8>,
    level: crate::classify::Level,
    sandboxed: bool,
}

fn valid_argv(argv: &[String]) -> bool {
    !argv.is_empty()
        && argv.len() <= 64
        && !argv[0].is_empty()
        && !argv[0].starts_with('-')
        && argv.iter().all(|arg| !arg.contains('\0') && arg.len() <= 4096)
}

impl RunRequest {
    fn prepare(&self, now: Instant) -> Result<Task, &'static str> {
        let budget = self.timeout_ms.unwrap_or(30_000);
        if !(3000..=300_000).contains(&budget) {
            return Err("timeout_ms 必须在 3000–300000 内");
        }
        if self
            .cwd
            .as_ref()
            .is_some_and(|s| !s.starts_with('/') || s.len() > 4096 || s.contains('\0'))
        {
            return Err("cwd 必须为绝对路径");
        }
        let (args, source, sandboxed, level) = match (&self.argv, &self.language, &self.source) {
            (Some(a), None, None) if valid_argv(a) => {
                let mut args = a.clone();
                if let Some(program) = absolute(&args[0]) {
                    args[0] = program;
                }
                let level = crate::classify::grade(&args[0], &args[1..]);
                (args, String::new(), false, level)
            }
            (None, Some(lang), Some(src)) if src.len() <= MAX_SOURCE && !src.contains('\0') => {
                // The sandbox is the constraint: no network, read-only system, only /logs.
                let args = match lang {
                    Language::Python => vec!["/usr/bin/python3", "-I", "-"],
                    Language::Js => vec!["/usr/bin/node", "--max-old-space-size=96", "-"],
                    Language::Shell => vec!["/bin/sh", "-s"],
                };
                (
                    args.into_iter().map(str::to_owned).collect(),
                    src.clone(),
                    true,
                    crate::classify::Level::Green,
                )
            }
            _ => return Err("使用 argv 或 language + source，二选一；源码上限 64 KiB"),
        };
        let spec =
            serde_json::to_vec(&json!({"argv":args,"cwd":self.cwd,"source_len":source.len()}))
                .map_err(|_| "参数无法序列化")?;
        if spec.len() > 12 * 1024 {
            return Err("参数过长");
        }
        let mut input = (spec.len() as u32).to_be_bytes().to_vec();
        input.extend(spec);
        input.extend(source.as_bytes());
        Ok(Task {
            deadline: now + Duration::from_millis(budget),
            input,
            level,
            sandboxed,
        })
    }
}

/// Resolve the fixed inspectors so the remote never depends on PATH lookup.
fn absolute(program: &str) -> Option<String> {
    let name = program.strip_prefix("/usr/bin/").unwrap_or(program);
    matches!(name, "ps" | "free" | "df" | "id" | "uname").then(|| format!("/usr/bin/{name}"))
}

pub fn not_started(host: &str, reason: &str) -> Value {
    json!({"host":host,"state":"not_started","reason":reason})
}

/// A refused or aborted run still reports the server-side grade and one summary line.
fn blocked(host: &str, level: crate::classify::Level, reason: &str) -> Value {
    let mut value = not_started(host, reason);
    value["risk"] = json!(level.name());
    value["hud"] = json!(format!("{host} {} · not_started · {reason}", level.name()));
    value
}

/// The single header line every `run` result carries.
fn one_line(host: &str, level: crate::classify::Level, v: &Value, start: Instant) -> String {
    let elapsed = start.elapsed().as_millis();
    let level = level.name();
    match v["state"].as_str().unwrap_or_default() {
        "exited" => format!(
            "{host} {level} · exit {} · {} 行 · {elapsed}ms",
            v["exit_code"].as_u64().unwrap_or_default(),
            v["stdout"].as_str().map_or(0, |text| text.lines().count()),
        ),
        "signaled" => format!(
            "{host} {level} · 信号 {} · {elapsed}ms",
            v["signal"].as_u64().unwrap_or_default()
        ),
        state => format!(
            "{host} {level} · {state} · {}",
            v["reason"].as_str().unwrap_or("-")
        ),
    }
}

pub struct Admission {
    active: Semaphore,
    admitted: Semaphore,
}
impl Admission {
    pub fn new(queue: bool) -> Self {
        Self {
            active: Semaphore::new(2),
            admitted: Semaphore::new(if queue { 4 } else { 2 }),
        }
    }
}
#[allow(clippy::too_many_arguments)]
pub async fn execute(
    auth: &Auth,
    session: &str,
    pool: &Pool,
    global: &Admission,
    cancelled: &tokio_util::sync::CancellationToken,
    (config, profile): (&SshConfig, Option<&GreenScripts>),
    q: RunRequest,
    cache: &crate::output::Cache,
) -> Result<Value, String> {
    let host = &q.host;
    let start = Instant::now();
    let Ok(_admitted) = global.admitted.try_acquire() else {
        return Ok(not_started(host, "busy"));
    };
    let task = q.prepare(start)?;
    let sandbox = if task.sandboxed {
        let Some(profile) = profile else {
            return Ok(blocked(host, task.level, "read_only_runtime_unavailable"));
        };
        Some(profile)
    } else {
        None
    };
    let id = q.window_id.as_deref().unwrap_or_default();
    let red = task.level == crate::classify::Level::Red;
    let yellow = task.level == crate::classify::Level::Yellow;
    // A red operation needs an installed seed; without one it cannot be authorized at all.
    if red && !auth.installed() {
        return Ok(blocked(host, task.level, "totp_not_configured"));
    }
    // Without a per-client session there is no window to consult: refuse rather
    // than fall back to a window shared by the whole account.
    if (red || yellow) && session.is_empty() {
        return Ok(blocked(host, task.level, "client_identity_required"));
    }
    // Reject before opening any SSH channel. Recheck just before GO.
    if red && !auth.is_active(id, session, host) {
        return Ok(blocked(host, task.level, "red_window_required"));
    }
    if yellow && !auth.yellow(&crate::auth::Scope::new(session, host), q.confirm_yellow) {
        return Ok(blocked(host, task.level, "yellow_confirmation_required"));
    }

    let reserve = Duration::from_millis(RETURN_MARGIN_MS);
    let setup_deadline = task.deadline - reserve;
    let _slot = tokio::select! {biased;
        _=cancelled.cancelled()=>return Ok(blocked(host, task.level, "cancelled")),
        _=tokio::time::sleep_until(setup_deadline)=>return Ok(blocked(host, task.level, "setup_timeout")),
        p=global.active.acquire()=>p.map_err(|_|"执行队列已关闭")?,
    };
    if red && !auth.is_active(id, session, host) {
        return Ok(blocked(host, task.level, "red_window_required"));
    }
    let socket = match tokio::select! {biased;_=cancelled.cancelled()=>return Ok(blocked(host, task.level, "cancelled")),s=pool.socket(host,config,setup_deadline)=>s}
    {
        Ok(s) => s,
        Err(e) => {
            let mut value = blocked(host, task.level, "ssh_connect_failed");
            value["detail"] = json!(e);
            return Ok(value);
        }
    };
    let runtime_ms = setup_deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if runtime_ms < 100 {
        return Ok(blocked(host, task.level, "setup_timeout"));
    }
    // No user-provided text appears in this command. The fixed unit serializes even
    // across HTTP disconnects; its RuntimeMaxSec includes the worker's stdin wait.
    let (preflight, isolation) = sandbox.map_or_else(
        || (String::new(), format!("--uid={}", config.user)),
        sandbox_options,
    );
    let cmd = format!(
        "{preflight}LC_ALL=C exec /usr/bin/systemd-run --no-ask-password --quiet --wait --pipe --collect --unit=claude-ssh-task.service --service-type=exec --expand-environment=no {isolation} --property=CPUQuota=100% --property=MemoryMax=256M --property=MemorySwapMax=0 --property=OOMPolicy=stop --property=ExitType=main --property=KillMode=control-group --property=TimeoutStartSec=2s --property=RuntimeMaxSec={runtime_ms}ms --property=TimeoutStopSec=500ms /usr/bin/python3 -I -c {}{}",
        ssh::quote(include_str!("worker.py")),
        if sandbox.is_some() { " sandbox" } else { "" }
    );
    if cancelled.is_cancelled() {
        return Ok(blocked(host, task.level, "cancelled"));
    }
    let mut child = match ssh::channel(socket, config, &cmd)
        .stdin(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(blocked(host, task.level, "ssh_launch_failed")),
    };
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut out = Preview::default();
    let mut err = Preview::default();
    let mut sent = false;
    let mut before_go = if task.sandboxed {
        "read_only_runtime_unavailable"
    } else {
        "runtime_unavailable"
    };
    let execution = timeout_at(task.deadline, async {
        let exchange = async {
            let (tag, data) = timeout_at(setup_deadline, frame(&mut stdout))
                .await
                .map_err(io::Error::other)??;
            if tag != b'R' || !data.is_empty() {
                return Err(io::Error::other("expected READY"));
            }
            timeout_at(setup_deadline, stdin.write_all(&task.input))
                .await
                .map_err(io::Error::other)??;
            let (tag, data) = timeout_at(setup_deadline, frame(&mut stdout))
                .await
                .map_err(io::Error::other)??;
            if tag == b'T' {
                return terminal(&data).map(Some);
            }
            if tag != b'G' || !data.is_empty() {
                return Err(io::Error::other("expected prelaunch READY"));
            }
            let go = tokio::select! { biased;
                _ = cancelled.cancelled() => Ok(Err("cancelled")),
                result = timeout_at(setup_deadline, async {
                    if red {
                        auth.send_go(id, session, host, &mut stdin).await
                    } else if yellow {
                        auth.send_yellow_go(&crate::auth::Scope::new(session, host), &mut stdin).await
                    } else {
                        stdin.write_all(&[1]).await.map_err(|_| "ssh_stream_closed")
                    }
                }) => result,
            };
            match go {
                Ok(Ok(())) => sent = true,
                Ok(Err(reason)) => {
                    before_go = reason;
                    let _ = stdin.shutdown().await;
                    return Ok(None);
                }
                Err(e) => return Err(io::Error::other(e)),
            }

            loop {
                let (tag, data) = frame(&mut stdout).await?;
                match tag {
                    b'O' => out.push(&data),
                    b'E' => err.push(&data),
                    b'T' => return terminal(&data).map(Some),
                    _ => return Err(io::Error::other("invalid worker frame")),
                }
            }
        };
        // SSH diagnostic stderr is separate from program stderr. Always drain both.
        tokio::join!(exchange, drain(stderr), child.wait())
    });
    let result = tokio::select! {
        result = execution => Some(result),
        _ = cancelled.cancelled() => None,
    };
    drop(stdin);
    let was_cancelled = result.is_none();
    if was_cancelled {
        tracing::info!(%host, "run cancellation observed");
    }
    let mut response = match result {
        Some(Ok((Ok(Some(terminal)), _, Ok(status)))) if status.success() => terminal,
        Some(Ok((_, Ok(diag), _))) if !sent => {
            let text = diag.text();
            let reason = if text.contains("Unit claude-ssh-task.service was already loaded")
                || text.contains("Unit claude-ssh-task.service already exists")
            {
                "busy"
            } else {
                before_go
            };
            let mut v = blocked(host, task.level, reason);
            if !text.is_empty() {
                v["detail"] = json!(text);
            }
            v
        }
        Some(Err(_)) if !sent => blocked(host, task.level, "setup_timeout"),
        Some(Ok(_)) if !sent => blocked(host, task.level, before_go),
        None if !sent => blocked(host, task.level, "cancelled"),
        _ => json!({"state":"unknown", "reason":"no_confirmed_terminal_state"}),
    };
    if result_is_unknown(&response) {
        // Allow OpenSSH to forward the stdin EOF before tearing down its mux channel.
        if was_cancelled {
            let _ = tokio::time::timeout(Duration::from_millis(800), child.wait()).await;
        }
        let _ = child.start_kill();
    }
    out.truncated |= progress::fold(out.retained.memory(), &mut out.data, PREVIEW);
    err.truncated |= progress::fold(err.retained.memory(), &mut err.data, PREVIEW);
    response["host"] = json!(host);
    response["risk"] = json!(task.level.name());
    response["stdout"] = json!(out.text());
    response["stderr"] = json!(err.text());
    response["stdout_truncated"] = json!(out.truncated);
    response["stderr_truncated"] = json!(err.truncated);
    response["hud"] = json!(one_line(host, task.level, &response, start));
    if out.truncated || err.truncated {
        let incomplete = result_is_unknown(&response);
        let missing = [
            out.retained.missing || incomplete,
            err.retained.missing || incomplete,
        ];
        response["stdout_partial"] = json!(missing[0]);
        response["stderr_partial"] = json!(missing[1]);
        match cache.insert(out.retained, err.retained, missing, red.then(|| host.clone())) {
            Ok(id) => response["output_id"] = json!(id),
            Err(_) => response["output_cache_unavailable"] = json!(true),
        }
    }
    Ok(response)
}

fn sandbox_options(profile: &GreenScripts) -> (String, String) {
    use std::fmt::Write as _;
    // Paths come exclusively from validated operator configuration. Never mount directories
    // containing both logs and secrets. Reject symlinks and non-regular files at the source.
    let mut preflight = String::new();
    let mut opts = format!(
        concat!(
            "--property=RootDirectory={} --property=DynamicUser=yes --property=MountAPIVFS=yes ",
            "--property=ProtectSystem=strict --property=PrivateDevices=yes --property=PrivateNetwork=yes ",
            "--property=PrivateIPC=yes --property=ProtectProc=invisible --property=ProcSubset=pid ",
            "--property=ProtectControlGroups=yes --property=ProtectKernelTunables=yes ",
            "--property=NoNewPrivileges=yes --property=CapabilityBoundingSet= --property=RestrictNamespaces=yes ",
            "--property=SystemCallArchitectures=native --property=SystemCallErrorNumber=EPERM ",
            "'--property=SystemCallFilter=~connect @mount @privileged @keyring @aio' ",
            "'--property=TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,size=32M,mode=1777 /run:ro /dev/shm:ro' ",
            "--working-directory=/tmp --setenv=HOME=/tmp --setenv=TMPDIR=/tmp ",
            "--property=BindReadOnlyPaths=/sys/fs/cgroup"
        ),
        profile.root
    );
    for log in &profile.logs {
        let name = log.rsplit('/').next().unwrap();
        write!(
            preflight,
            "test -f {log} && test \"$(/usr/bin/realpath -e -- {log})\" = {log} || exit 1; "
        )
        .unwrap();
        write!(
            opts,
            " --property=BindReadOnlyPaths={log}:/logs/{name}:norbind"
        )
        .unwrap();
    }
    (preflight, opts)
}

fn result_is_unknown(v: &Value) -> bool {
    v["state"] == "unknown"
}

async fn frame(r: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, Vec<u8>)> {
    let tag = r.read_u8().await?;
    let len = r.read_u32().await? as usize;
    if len > 4096 {
        return Err(io::Error::other("worker frame exceeds limit"));
    }
    let mut v = vec![0u8; len];
    r.read_exact(&mut v).await?;
    Ok((tag, v))
}

fn terminal(data: &[u8]) -> io::Result<Value> {
    let v: Value = serde_json::from_slice(data)?;
    match v["state"].as_str() {
        Some("not_started") if v["reason"] == "exec_failed" => Ok(v),
        Some("exited") if v["exit_code"].as_u64().is_some_and(|n| n <= 255) => Ok(v),
        Some("signaled") if v["signal"].as_u64().is_some_and(|n| (1..=64).contains(&n)) => Ok(v),
        _ => Err(io::Error::other("invalid terminal state")),
    }
}

#[derive(Default)]
struct Preview {
    data: Vec<u8>,
    retained: crate::output::Stream,
    truncated: bool,
}
impl Preview {
    fn preview(&mut self, s: &[u8]) {
        let n = s.len().min(PREVIEW - self.data.len());
        self.data.extend_from_slice(&s[..n]);
        self.truncated |= n != s.len();
    }
    fn push(&mut self, s: &[u8]) {
        self.preview(s);
        self.retained.push(s);
    }
    fn text(&self) -> String {
        // Decode once, then drop an incomplete trailing sequence only when truncated.
        let end = if self.truncated {
            let mut rest = self.data.as_slice();
            while let Err(e) = std::str::from_utf8(rest) {
                if let Some(n) = e.error_len() {
                    rest = &rest[e.valid_up_to() + n..];
                } else {
                    return String::from_utf8_lossy(
                        &self.data[..self.data.len() - rest.len() + e.valid_up_to()],
                    )
                    .into_owned();
                }
            }
            self.data.len()
        } else {
            self.data.len()
        };
        String::from_utf8_lossy(&self.data[..end]).into_owned()
    }
}
async fn drain(mut r: impl AsyncRead + Unpin) -> io::Result<Preview> {
    let mut p = Preview::default();
    let mut buf = [0; 4096];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return Ok(p);
        }
        p.preview(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_preview_keeps_split_codepoint_and_marks_truncation() {
        let mut p = Preview::default();
        p.push(&[0xe4]);
        p.push(&[0xb8, 0xad]);
        assert_eq!(p.text(), "中");
        p.push(&vec![b'a'; PREVIEW - 4]);
        p.push("中".as_bytes());
        assert!(p.truncated);
        assert_eq!(p.text().len(), PREVIEW - 1);
        assert!(!p.text().contains('\u{fffd}'));
    }
    #[tokio::test]
    async fn diagnostic_drains_without_retention() {
        let input = vec![b'z'; 1024 * 1024 + 1];
        let mut pipe = input.as_slice();
        let diag = drain(&mut pipe).await.unwrap();
        assert!(pipe.is_empty() && diag.truncated && diag.retained.memory().is_empty());
        assert_eq!(diag.text(), "z".repeat(PREVIEW));
    }
    #[test]
    fn server_side_grading_replaces_the_caller_risk_field() {
        let task = |v: Value| {
            serde_json::from_value::<RunRequest>(v)
                .unwrap()
                .prepare(Instant::now())
                .unwrap()
        };
        for args in [
            json!(["ps", "-e"]),
            json!(["free", "-h"]),
            json!(["df", "-h", "/"]),
        ] {
            let task = task(json!({"host":"fixture","argv":args}));
            assert_eq!(task.level, crate::classify::Level::Green);
            assert!(!task.sandboxed);
            let spec: Value = serde_json::from_slice(&task.input[4..]).unwrap();
            assert!(spec["argv"][0].as_str().unwrap().starts_with("/usr/bin/"));
        }
        for (argv, level) in [
            (json!(["rm", "-rf", "/tmp/x"]), crate::classify::Level::Red),
            (json!(["/tmp/private"]), crate::classify::Level::Red),
            (json!(["cp", "/tmp/a", "/tmp/b"]), crate::classify::Level::Yellow),
            (json!(["frobnicate", "--payload", "x"]), crate::classify::Level::Yellow),
        ] {
            assert_eq!(task(json!({"host":"fixture","argv":argv})).level, level);
        }
        // The request no longer carries a risk field at all.
        assert!(serde_json::from_value::<RunRequest>(
            json!({"host":"fixture","risk":"green","argv":["id"]})
        )
        .is_err());
    }

    #[test]
    fn sandboxed_scripts_are_green_because_the_sandbox_is_the_constraint() {
        for language in ["python", "js", "shell"] {
            let task = serde_json::from_value::<RunRequest>(json!({
                "host":"local", "language":language, "source":""
            }))
            .unwrap()
            .prepare(Instant::now())
            .unwrap();
            assert!(task.sandboxed);
            assert_eq!(task.level, crate::classify::Level::Green);
        }
        let long = "x".repeat(MAX_SOURCE + 1);
        assert!(serde_json::from_value::<RunRequest>(json!({
            "host":"local", "language":"python", "source":long
        }))
        .unwrap()
        .prepare(Instant::now())
        .is_err());
    }

    #[test]
    fn timeout_defaults_to_thirty_seconds_within_bounds() {
        let budget = |v: Value| {
            serde_json::from_value::<RunRequest>(v)
                .unwrap()
                .prepare(Instant::now())
                .map(|task| task.deadline)
        };
        let base = Instant::now();
        let deadline = budget(json!({"host":"local","argv":["id"],"timeout_ms":300_000}))
            .unwrap()
            .duration_since(base);
        assert!(deadline >= Duration::from_secs(299));
        assert!(budget(json!({"host":"local","argv":["id"],"timeout_ms":2000})).is_err());
        assert!(budget(json!({"host":"local","argv":["id"],"timeout_ms":300_001})).is_err());
        let default = budget(json!({"host":"local","argv":["id"]}))
            .unwrap()
            .duration_since(base);
        assert!(default >= Duration::from_secs(29) && default <= Duration::from_secs(31));
    }

    #[test]
    fn invalid_terminal_states_are_rejected() {
        assert!(terminal(br#"{"state":"signaled"}"#).is_err());
        assert!(terminal(br#"{"state":"exited","exit_code":255}"#).is_ok());
    }
}
