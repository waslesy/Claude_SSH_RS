//! Synchronous managed execution. The SSH channel carries a fixed launcher; stdin carries argv/source.
//!
//! The sandbox (`systemd-run` with strict namespacing) is the only boundary for script execution.
//! Command-string classification has been removed: argv-based execution requires a live red window.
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
    sandboxed: bool,
}

fn valid_argv(argv: &[String]) -> bool {
    !argv.is_empty()
        && argv.len() <= 64
        && !argv[0].is_empty()
        && !argv[0].starts_with('-')
        && argv
            .iter()
            .all(|arg| !arg.contains('\0') && arg.len() <= 4096)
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
        let (args, source, sandboxed) = match (&self.argv, &self.language, &self.source) {
            (Some(a), None, None) if valid_argv(a) => {
                let mut args = a.clone();
                if let Some(program) = absolute(&args[0]) {
                    args[0] = program;
                }
                (args, String::new(), false)
            }
            (None, Some(lang), Some(src)) if src.len() <= MAX_SOURCE && !src.contains('\0') => {
                // Interpreters run inside the configured root, never on the host as a fallback.
                let args = match lang {
                    Language::Python => vec!["/usr/bin/python3", "-I", "-"],
                    Language::Js => vec!["/usr/bin/node", "--max-old-space-size=96", "-"],
                    Language::Shell => vec!["/bin/sh", "-s"],
                };
                (
                    args.into_iter().map(str::to_owned).collect(),
                    src.clone(),
                    true,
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

/// A refused or aborted run still reports one summary line.
fn blocked(host: &str, reason: &str) -> Value {
    let mut value = not_started(host, reason);
    value["hud"] = json!(format!("{host} not_started · {reason}"));
    value
}

/// The single header line every `run` result carries.
fn one_line(host: &str, v: &Value, start: Instant) -> String {
    let elapsed = start.elapsed().as_millis();
    match v["state"].as_str().unwrap_or_default() {
        "exited" => format!(
            "{host} · exit {} · {} 行 · {elapsed}ms{}",
            v["exit_code"].as_u64().unwrap_or_default(),
            v["stdout"].as_str().map_or(0, |text| text.lines().count()),
            if v["stderr"].as_str().is_some_and(|s| !s.is_empty()) {
                " · 有 stderr，请核对"
            } else {
                ""
            },
        ),
        "signaled" => format!(
            "{host} · 信号 {} · {elapsed}ms",
            v["signal"].as_u64().unwrap_or_default()
        ),
        state => format!("{host} · {state} · {}", v["reason"].as_str().unwrap_or("-")),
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
            return Ok(blocked(host, "read_only_runtime_unavailable"));
        };
        Some(profile)
    } else {
        None
    };
    // Scripts run inside the sandbox and need no red window.
    // argv-based execution always requires a live red window.
    let id = q.window_id.as_deref().unwrap_or_default();
    if !task.sandboxed {
        if !auth.installed() {
            return Ok(blocked(host, "totp_not_configured"));
        }
        if session.is_empty() {
            return Ok(blocked(host, "client_identity_required"));
        }
        if !auth.is_active(id, session, host) {
            return Ok(blocked(host, "red_window_required"));
        }
    }

    if session.is_empty() && sandbox.is_some_and(|p| p.project.is_some()) {
        return Ok(blocked(host, "client_identity_required"));
    }
    let reserve = Duration::from_millis(RETURN_MARGIN_MS);
    let setup_deadline = task.deadline - reserve;
    let _slot = tokio::select! {biased;
        _=cancelled.cancelled()=>return Ok(blocked(host, "cancelled")),
        _=tokio::time::sleep_until(setup_deadline)=>return Ok(blocked(host, "setup_timeout")),
        p=global.active.acquire()=>p.map_err(|_|"执行队列已关闭")?,
    };
    // Recheck the red window just before we open an SSH channel.
    if !task.sandboxed && !auth.is_active(id, session, host) {
        return Ok(blocked(host, "red_window_required"));
    }
    let socket = match tokio::select! {biased;_=cancelled.cancelled()=>return Ok(blocked(host, "cancelled")),s=pool.socket(host,config,setup_deadline)=>s}
    {
        Ok(s) => s,
        Err(e) => {
            let mut value = blocked(host, "ssh_connect_failed");
            value["detail"] = json!(e);
            return Ok(value);
        }
    };
    let runtime_ms = setup_deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if runtime_ms < 100 {
        return Ok(blocked(host, "setup_timeout"));
    }
    // No user-provided text appears in this command. The fixed unit serializes even
    // across HTTP disconnects; its RuntimeMaxSec includes the worker's stdin wait.
    let (preflight, isolation) = sandbox.map_or_else(
        || (String::new(), format!("--uid={}", config.user)),
        |p| sandbox_options(p, session, host),
    );
    let worker = if let Some(h) = config.file_helper.as_ref().filter(|h| h.worker) {
        // Installed at the same trusted absolute path inside RootDirectory.
        let path = if let Some(profile) = sandbox {
            format!("{}{}", profile.root, h.path)
        } else {
            h.path.clone()
        };
        let hash = h.sha256.to_ascii_lowercase();
        let check = format!(
            r#"digest=$(/usr/bin/sha256sum {}) || exit 126; test "${{digest%% *}}" = {} || exit 126; "#,
            ssh::quote(&path),
            hash
        );
        let program = format!(
            "{} --protocol-v1 worker {hash} {}",
            ssh::quote(&h.path),
            if sandbox.is_some() { "sandbox" } else { "argv" }
        );
        (check, program)
    } else {
        return Ok(blocked(host, "runtime_unavailable"));
    };
    let (check, program) = worker;
    let cmd = format!(
        "{preflight}{check}LC_ALL=C exec /usr/bin/systemd-run --no-ask-password --quiet --wait --pipe --collect --unit=claude-ssh-task.service --service-type=exec --expand-environment=no {isolation} --property=CPUQuota=100% --property=MemoryMax=256M --property=MemorySwapMax=0 --property=OOMPolicy=stop --property=ExitType=main --property=KillMode=control-group --property=TimeoutStartSec=2s --property=RuntimeMaxSec={runtime_ms}ms --property=TimeoutStopSec=500ms {program}"
    );
    if cancelled.is_cancelled() {
        return Ok(blocked(host, "cancelled"));
    }
    let mut child = match ssh::channel(socket, config, &cmd)
        .stdin(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(blocked(host, "ssh_launch_failed")),
    };
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut out = Preview::default();
    let mut err = Preview::default();
    let mut sent = false;
    let mut cancelling = false;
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
                    if task.sandboxed {
                        stdin.write_all(&[1]).await.map_err(|_| "ssh_stream_closed")
                    } else {
                        auth.send_go(id, session, host, &mut stdin).await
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

            // Keep the same read future across cancellation: a frame may be half read.
            let receive = async {
                loop {
                    let (tag, data) = frame(&mut stdout).await?;
                    match tag {
                        b'O' => out.push(&data),
                        b'E' => err.push(&data),
                        b'T' => return terminal(&data).map(Some),
                        b'C' if data.is_empty() => return Ok(Some(json!({"state":"cancelled"}))),
                        _ => return Err(io::Error::other("invalid worker frame")),
                    }
                }
            };
            tokio::pin!(receive);
            tokio::select! {
                biased;
                reply = &mut receive => reply,
                _ = cancelled.cancelled() => {
                    cancelling = true;
                    stdin.write_all(b"C").await?;
                    receive.await
                }
            }
        };
        // SSH diagnostic stderr is separate from program stderr. Always drain both.
        tokio::join!(exchange, drain(stderr), child.wait())
    });
    // Cancellation before GO is checked above. After GO allow bounded time for
    // the control-group stop and the SSH exit status, not the full task budget.
    let result = {
        tokio::pin!(execution);
        tokio::select! {
            biased;
            result = &mut execution => Some(result),
            _ = cancelled.cancelled() => tokio::time::timeout(Duration::from_secs(3),execution).await.ok(),
        }
    };
    drop(stdin);
    let was_cancelled = cancelled.is_cancelled();
    if was_cancelled {
        tracing::info!(%host, "run cancellation observed");
    }
    let mut response = match result {
        Some(Ok((Ok(Some(terminal)), _, Ok(status))))
            if confirmed(&terminal, status.code(), cancelling) =>
        {
            terminal
        }
        Some(Ok((_, Ok(diag), _))) if !sent => {
            let text = diag.text();
            let reason = if text.contains("Unit claude-ssh-task.service was already loaded")
                || text.contains("Unit claude-ssh-task.service already exists")
            {
                "busy"
            } else {
                before_go
            };
            let mut v = blocked(host, reason);
            if !text.is_empty() {
                v["detail"] = json!(text);
            }
            v
        }
        Some(Err(_)) if !sent => blocked(host, "setup_timeout"),
        Some(Ok(_)) if !sent => blocked(host, before_go),
        None if !sent => blocked(host, "cancelled"),
        _ => json!({"state":"unknown", "reason":"no_confirmed_terminal_state"}),
    };
    if result_is_unknown(&response) {
        // Allow OpenSSH to forward the stdin EOF before tearing down its mux channel.
        if was_cancelled {
            let _ = tokio::time::timeout(Duration::from_millis(800), child.wait()).await;
        }
        let _ = child.start_kill();
    }
    for stream in [&mut out, &mut err] {
        if !stream.truncated {
            stream.truncated = progress::fold(stream.retained.memory(), &mut stream.data, PREVIEW);
        }
    }
    response["host"] = json!(host);
    response["stdout"] = json!(out.text());
    response["stderr"] = json!(err.text());
    response["stdout_truncated"] = json!(out.truncated);
    response["stderr_truncated"] = json!(err.truncated);
    response["hud"] = json!(one_line(host, &response, start));
    if out.truncated || err.truncated {
        let incomplete = result_is_unknown(&response);
        let missing = [
            out.retained.missing || incomplete,
            err.retained.missing || incomplete,
        ];
        response["stdout_partial"] = json!(missing[0]);
        response["stderr_partial"] = json!(missing[1]);
        match cache.insert(
            out.retained,
            err.retained,
            missing,
            (!task.sandboxed).then(|| host.clone()),
        ) {
            Ok(id) => response["output_id"] = json!(id),
            Err(_) => response["output_cache_unavailable"] = json!(true),
        }
    }
    Ok(response)
}

fn sandbox_options(profile: &GreenScripts, session: &str, host: &str) -> (String, String) {
    use std::fmt::Write as _;
    // Paths come exclusively from validated operator configuration. Never mount directories
    // containing both logs and secrets. Reject symlinks and non-regular files at the source.
    let mut preflight = String::new();
    let mut opts = format!(
        concat!(
            "--property=RootDirectory={} --property=DynamicUser=yes --property=MountAPIVFS=yes ",
            "--property=ProtectSystem=strict --property=PrivateDevices=yes --property=PrivateNetwork=yes ",
            "--property=PrivateIPC=yes --property=ProtectProc=invisible ",
            "--property=ProtectControlGroups=yes --property=ProtectKernelTunables=yes ",
            "--property=NoNewPrivileges=yes --property=CapabilityBoundingSet= --property=RestrictNamespaces=yes ",
            "--property=SystemCallArchitectures=native --property=SystemCallErrorNumber=EPERM ",
            "'--property=SystemCallFilter=~connect @mount @privileged @keyring @aio' ",
            // DynamicUser enforces private /tmp and /var/tmp. Let systemd choose its native
            // backing: 255 only accepts booleans and newer versions can use disconnected tmpfs.
            "'--property=TemporaryFileSystem=/run:ro /dev/shm:ro' ",
            "--working-directory=/tmp --setenv=HOME=/tmp --setenv=TMPDIR=/tmp ",
            "--property=BindReadOnlyPaths=/sys/fs/cgroup"
        ),
        profile.root
    );
    // Keep existing profiles PID-only. The opt-in is a live, read-only procfs,
    // not a five-file snapshot; hidepid, private networking and seccomp still apply.
    if profile.system_info {
        // '+' resolves the mount inside RootDirectory, not against the host root.
        opts.push_str(" --property=ProcSubset=all --property=ReadOnlyPaths=+/proc");
    } else {
        opts.push_str(" --property=ProcSubset=pid");
    }
    if let Some(project) = &profile.project {
        use sha2::{Digest, Sha256};
        let key = Sha256::digest(format!("{host}\0{session}\0{}", profile.root));
        let scope = format!(
            "claude-ssh-{project}-{}",
            data_encoding::HEXLOWER.encode(&key[..16])
        );
        write!(opts," --property=StateDirectory={scope} --property=StateDirectoryMode=0700 --setenv=CLAUDE_WORK=/var/lib/{scope} --setenv=CARGO_TARGET_DIR=/var/lib/{scope}/target --setenv=CARGO_HOME=/tmp/cargo --setenv=CARGO_NET_OFFLINE=true --setenv=CARGO_BUILD_JOBS=1").unwrap();
    }
    if !profile.logs.is_empty() {
        preflight.push_str("set --; ");
        for log in &profile.logs {
            let name = log.rsplit('/').next().unwrap();
            write!(
                preflight,
                concat!(
                    "if test -e {0} || test -L {0}; then ",
                    "test -f {0} && test \"$(/usr/bin/realpath -e -- {0})\" = {0} || exit 1; ",
                    "set -- \"$@\" --property=BindReadOnlyPaths=-{0}:/logs/{1}:norbind; fi; "
                ),
                log, name
            )
            .unwrap();
        }
        opts.push_str(" \"$@\"");
    }
    (preflight, opts)
}

fn confirmed(terminal: &Value, code: Option<i32>, cancelling: bool) -> bool {
    if terminal["state"] == "cancelled" {
        cancelling && code == Some(125)
    } else {
        code == Some(0)
    }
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
        if self.data.len() + s.len() <= PREVIEW {
            self.data.extend_from_slice(s);
            return;
        }
        self.truncated = true;
        let half = PREVIEW / 2;
        if self.data.len() < half {
            self.data.extend_from_slice(&s[..half - self.data.len()]);
        }
        if s.len() >= half {
            self.data.truncate(half);
            self.data.extend_from_slice(&s[s.len() - half..]);
        } else {
            let drop = self.data.len() + s.len() - PREVIEW;
            self.data.drain(half..half + drop);
            self.data.extend_from_slice(s);
        }
    }
    fn push(&mut self, s: &[u8]) {
        self.preview(s);
        self.retained.push(s);
    }
    fn text(&self) -> String {
        if !self.truncated || self.data.len() < PREVIEW {
            return String::from_utf8_lossy(&self.data).into_owned();
        }
        const GAP: &str = "\n...\n";
        let head = &self.data[..(PREVIEW - GAP.len()) / 2];
        let mut tail = &self.data[head.len() + GAP.len()..];
        let mut rest = head;
        while let Err(err) = std::str::from_utf8(rest) {
            rest = &rest[err.valid_up_to()..];
            let Some(n) = err.error_len() else { break };
            rest = &rest[n..];
        }
        let end = if std::str::from_utf8(rest).is_ok() {
            head.len()
        } else {
            head.len() - rest.len()
        };
        while matches!(tail.first(), Some(0x80..=0xbf)) {
            tail = &tail[1..];
        }
        format!(
            "{}{GAP}{}",
            String::from_utf8_lossy(&head[..end]),
            String::from_utf8_lossy(tail)
        )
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
        assert_eq!(p.text().len(), PREVIEW);
        assert!(p.text().starts_with('中') && p.text().ends_with('中'));
        assert!(!p.text().contains('\u{fffd}'));
    }
    #[tokio::test]
    async fn diagnostic_drains_without_retention() {
        let input = vec![b'z'; 1024 * 1024 + 1];
        let mut pipe = input.as_slice();
        let diag = drain(&mut pipe).await.unwrap();
        assert!(pipe.is_empty() && diag.truncated && diag.retained.memory().is_empty());
        assert_eq!(
            diag.text(),
            format!("{}\n...\n{}", "z".repeat(3069), "z".repeat(3070))
        );
    }
    #[test]
    fn tail_survives_spool_limit_and_split_utf8() {
        let mut p = Preview::default();
        p.push(b"start");
        for _ in 0..1024 {
            p.push("中".repeat(1400).as_bytes());
        }
        for byte in "失败: end".as_bytes() {
            p.push(&[*byte]);
        }
        let text = p.text();
        assert!(p.retained.missing && text.len() <= PREVIEW);
        assert!(text.starts_with("start") && text.ends_with("失败: end"));
        assert!(!text.contains('�'));
    }
    #[test]
    fn project_directory_scoped_to_host_and_session() {
        let mut p = GreenScripts {
            root: "/srv/isolated".into(),
            system_info: false,
            project: Some("demo".into()),
            logs: vec![],
        };
        let a = sandbox_options(&p, "session-a", "h").1;
        assert!(
            a.contains("StateDirectory=claude-ssh-demo-")
                && a.contains("CARGO_NET_OFFLINE=true")
                && !a.contains("session-a")
        );
        assert_eq!(a, sandbox_options(&p, "session-a", "h").1);
        assert_ne!(a, sandbox_options(&p, "session-b", "h").1);
        assert_ne!(a, sandbox_options(&p, "session-a", "other").1);
        p.project = None;
        assert!(!sandbox_options(&p, "s", "h").1.contains("StateDirectory="));
    }
    #[test]
    fn sandbox_optional_mounts_only_include_present_regular_files() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(crate::auth::pending_id().unwrap());
        std::fs::create_dir(&root).unwrap();
        let log = root.join("present");
        let missing = root.join("missing");
        std::fs::write(&log, b"ok").unwrap();
        let profile = GreenScripts {
            root: "/srv/sandbox".into(),
            system_info: false,
            project: None,
            logs: vec![log.display().to_string(), missing.display().to_string()],
        };
        let (check, opts) = sandbox_options(&profile, "s", "h");
        let run = || {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("{check}printf '%s\\n' {opts}"))
                .output()
                .unwrap()
        };
        let output = run();
        assert!(output.status.success());
        let args = String::from_utf8(output.stdout).unwrap();
        assert!(args.contains(":/logs/present:norbind") && !args.contains("missing"));
        assert!(args.contains("PrivateNetwork=yes") && args.contains("DynamicUser=yes"));
        // Avoid version-specific transient unit properties; DynamicUser is asserted above.
        assert!(!args.contains("--property=PrivateTmp"));
        assert!(!args.contains("TemporaryFileSystem=/tmp"));
        symlink(&log, &missing).unwrap();
        assert!(!run().status.success());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sandboxed_scripts_run_in_sandbox_argv_does_not() {
        for language in ["python", "js", "shell"] {
            let task = serde_json::from_value::<RunRequest>(json!({
                "host":"local", "language":language, "source":""
            }))
            .unwrap()
            .prepare(Instant::now())
            .unwrap();
            assert!(task.sandboxed);
        }
        let argv_task = serde_json::from_value::<RunRequest>(json!({
            "host":"local", "argv":["id"]
        }))
        .unwrap()
        .prepare(Instant::now())
        .unwrap();
        assert!(!argv_task.sandboxed);
        // confirm_yellow no longer exists in the schema.
        assert!(
            serde_json::from_value::<RunRequest>(
                json!({"host":"fixture","confirm_yellow":true,"argv":["id"]})
            )
            .is_err()
        );
        let long = "x".repeat(MAX_SOURCE + 1);
        assert!(
            serde_json::from_value::<RunRequest>(json!({
                "host":"local", "language":"python", "source":long
            }))
            .unwrap()
            .prepare(Instant::now())
            .is_err()
        );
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
    fn cancel_requires_explicit_ack_and_matching_exit() {
        let ack = json!({"state":"cancelled"});
        assert!(confirmed(&ack, Some(125), true));
        assert!(!confirmed(&ack, Some(125), false));
        for status in [None, Some(0), Some(255)] {
            assert!(!confirmed(&ack, status, true));
        }
        let normal = json!({"state":"exited","exit_code":125});
        assert!(confirmed(&normal, Some(0), true));
        assert!(!confirmed(&normal, Some(125), true));
        assert!(terminal(br#"{"state":"cancelled"}"#).is_err());
    }

    #[test]
    fn invalid_terminal_states_are_rejected() {
        assert!(terminal(br#"{"state":"signaled"}"#).is_err());
        assert!(terminal(br#"{"state":"exited","exit_code":255}"#).is_ok());
    }
}
