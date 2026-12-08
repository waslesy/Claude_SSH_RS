//! Synchronous managed execution. The SSH channel carries a fixed launcher; stdin carries argv/source.
use std::{future::poll_fn, io, pin::Pin, process::Stdio, task::Poll, time::Duration};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::{Instant, timeout_at},
};

use crate::{auth::Auth, config::SshConfig, pool::Pool, ssh};

#[path = "progress.rs"]
mod progress;

const PREVIEW: usize = 6 * 1024; // Per stream, measured in original bytes.
const MAX_SOURCE: usize = 64 * 1024;
const RETURN_MARGIN_MS: u64 = 1800;

#[derive(Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Language {
    Python,
    Js,
    Shell,
}
#[derive(Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Risk {
    Green,
    Red,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub host: String,
    #[schemars(
        description = "固定只读 argv 可声明 green 免审批。其余调用须提供本主机有效 window_id。"
    )]
    risk: Risk,
    window_id: Option<String>,
    argv: Option<Vec<String>>,
    language: Option<Language>,
    source: Option<String>,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
}

struct Task {
    deadline: Instant,
    input: Vec<u8>,
    red: bool,
}

impl RunRequest {
    fn prepare(&self, now: Instant) -> Result<Task, &'static str> {
        let budget = self.timeout_ms.unwrap_or(20_000);
        if !(3000..=25_000).contains(&budget) {
            return Err("timeout_ms 必须在 3000–25000 内");
        }
        if self
            .cwd
            .as_ref()
            .is_some_and(|s| !s.starts_with('/') || s.len() > 4096 || s.contains('\0'))
        {
            return Err("cwd 必须为绝对路径");
        }
        let (args, source, red) = match (&self.argv, &self.language, &self.source) {
            (Some(a), None, None)
                if !a.is_empty()
                    && a.len() <= 64
                    && !a[0].is_empty()
                    && !a[0].starts_with('-')
                    && a.iter().all(|s| !s.contains('\0')) =>
            {
                let query = self.cwd.is_none()
                    && match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                        ["/usr/bin/id" | "/usr/bin/uname"] => true,
                        ["/usr/bin/du", "-s" | "-sh", "--", path]
                        | ["/usr/bin/sha256sum", "--", path] => {
                            path.starts_with('/') && path.len() <= 4096
                        }
                        _ => false,
                    };
                (a.iter().map(String::as_str).collect::<Vec<_>>(), "", !query)
            }
            (None, Some(lang), Some(src)) if src.len() <= MAX_SOURCE && !src.contains('\0') => {
                let args = match lang {
                    Language::Python => vec!["/usr/bin/python3", "-I", "-"],
                    Language::Js => vec!["/usr/bin/node", "--max-old-space-size=96", "-"],
                    Language::Shell => vec!["/bin/sh", "-s"],
                };
                (args, src.as_str(), true)
            }
            _ => return Err("使用 argv 或 language + source，二选一；源码上限 64 KiB"),
        };
        let spec =
            serde_json::to_vec(&json!({"argv":args,"cwd":self.cwd,"source_len":source.len()}))
                .unwrap();
        if spec.len() > 12 * 1024 {
            return Err("参数过长");
        }
        let mut input = (spec.len() as u32).to_be_bytes().to_vec();
        input.extend(spec);
        input.extend(source.as_bytes());
        Ok(Task {
            deadline: now + Duration::from_millis(budget),
            input,
            red: red || self.risk == Risk::Red,
        })
    }
}

pub fn not_started(host: &str, reason: &str) -> Value {
    json!({"host":host,"state":"not_started","reason":reason})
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
pub async fn execute(
    auth: &Auth,
    pool: &Pool,
    global: &Admission,
    cancelled: &tokio_util::sync::CancellationToken,
    config: &SshConfig,
    q: RunRequest,
    cache: &crate::output::Cache,
) -> Result<Value, String> {
    let host = &q.host;
    let start = Instant::now();
    let Ok(_admitted) = global.admitted.try_acquire() else {
        return Ok(not_started(host, "busy"));
    };
    let task = q.prepare(start)?;
    let id = q.window_id.as_deref().unwrap_or_default();
    // Reject before opening any SSH channel. Recheck after READY and just before GO.
    if task.red && !auth.is_active(id, host) {
        return Ok(not_started(host, "red_window_required"));
    }

    let reserve = Duration::from_millis(RETURN_MARGIN_MS);
    let setup_deadline = task.deadline - reserve;
    let _slot = tokio::select! {biased;
        _=cancelled.cancelled()=>return Ok(not_started(host,"cancelled")),
        _=tokio::time::sleep_until(setup_deadline)=>return Ok(not_started(host,"setup_timeout")),
        p=global.active.acquire()=>p.map_err(|_|"执行队列已关闭")?,
    };
    if task.red && !auth.is_active(id, host) {
        return Ok(not_started(host, "red_window_required"));
    }
    let socket = match tokio::select! {biased;_=cancelled.cancelled()=>return Ok(not_started(host,"cancelled")),s=pool.socket(host,config,setup_deadline)=>s}
    {
        Ok(s) => s,
        Err(e) => {
            return Ok(
                json!({"host":host,"state":"not_started","reason":"ssh_connect_failed","detail":e}),
            );
        }
    };
    let runtime_ms = setup_deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if runtime_ms < 100 {
        return Ok(not_started(host, "setup_timeout"));
    }
    // No user-provided text appears in this command. The fixed unit serializes even
    // across HTTP disconnects; its RuntimeMaxSec includes the worker's stdin wait.
    let cmd = format!(
        "LC_ALL=C exec /usr/bin/systemd-run --no-ask-password --quiet --wait --pipe --collect --unit=claude-ssh-task.service --service-type=exec --expand-environment=no --uid={} --property=CPUQuota=100% --property=MemoryMax=256M --property=MemorySwapMax=0 --property=OOMPolicy=stop --property=ExitType=cgroup --property=KillMode=control-group --property=TimeoutStartSec=2s --property=RuntimeMaxSec={runtime_ms}ms --property=TimeoutStopSec=500ms /usr/bin/python3 -I -c {}",
        config.user,
        ssh::quote(include_str!("worker.py"))
    );
    if cancelled.is_cancelled() {
        return Ok(not_started(host, "cancelled"));
    }
    let mut child = match ssh::channel(socket, config, &cmd)
        .stdin(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(not_started(host, "ssh_launch_failed")),
    };
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut out = Preview::default();
    let mut err = Preview::default();
    let mut sent = false;
    let mut before_go = "runtime_unavailable";
    let result = timeout_at(task.deadline, async {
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
            let go = timeout_at(
                setup_deadline,
                poll_fn(|cx| {
                    if cancelled.is_cancelled() {
                        return Poll::Ready(Err("cancelled"));
                    }
                    if Instant::now() >= setup_deadline {
                        return Poll::Ready(Err("setup_timeout"));
                    }
                    let mut launch = || match Pin::new(&mut stdin).poll_write(cx, &[1]) {
                        Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                        Poll::Ready(Ok(1)) => Ok(()),
                        _ => Err(io::Error::other("SSH stdin closed")),
                    };
                    if !task.red {
                        return match launch() {
                            Ok(()) => Poll::Ready(Ok(())),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                            Err(_) => Poll::Ready(Err("ssh_stream_closed")),
                        };
                    }
                    let mut pending = false;
                    let result = auth.dispatch(id, host, || {
                        let r = launch();
                        pending = r
                            .as_ref()
                            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock);
                        r
                    });
                    if pending {
                        Poll::Pending
                    } else {
                        Poll::Ready(result)
                    }
                }),
            )
            .await;
            match go {
                Ok(Ok(())) => sent = true,
                Ok(Err(reason)) => {
                    before_go = reason;
                    let _ = stdin.shutdown().await;
                    return Ok(None);
                }
                Err(e) => return Err(io::Error::other(e)),
            }
            drop(stdin);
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
    })
    .await;
    let mut response = match result {
        Ok((Ok(Some(terminal)), _, Ok(status))) if status.success() => terminal,
        Ok((_, Ok(diag), _)) if !sent => {
            let text = diag.text();
            let reason = if text.contains("Unit claude-ssh-task.service was already loaded")
                || text.contains("Unit claude-ssh-task.service already exists")
            {
                "busy"
            } else {
                before_go
            };
            let mut v = not_started(host, reason);
            if !text.is_empty() {
                v["detail"] = json!(text);
            }
            v
        }
        Err(_) if !sent => not_started(host, "setup_timeout"),
        Ok(_) if !sent => not_started(host, before_go),
        _ => json!({"state":"unknown", "reason":"no_confirmed_terminal_state"}),
    };
    if result_is_unknown(&response) {
        let _ = child.start_kill();
    }
    out.truncated |= progress::fold(&out.retained, &mut out.data, PREVIEW);
    err.truncated |= progress::fold(&err.retained, &mut err.data, PREVIEW);
    response["host"] = json!(host);
    response["stdout"] = json!(out.text());
    response["stderr"] = json!(err.text());
    response["stdout_truncated"] = json!(out.truncated);
    response["stderr_truncated"] = json!(err.truncated);
    if out.truncated || err.truncated {
        let incomplete = result_is_unknown(&response);
        match cache.insert(
            out.retained,
            err.retained,
            [out.missing || incomplete, err.missing || incomplete],
        ) {
            Ok(id) => response["output_id"] = json!(id),
            Err(_) => response["output_cache_unavailable"] = json!(true),
        }
    }
    Ok(response)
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
    retained: Vec<u8>,
    missing: bool,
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
        let n = s.len().min(crate::output::STREAM_CAP - self.retained.len());
        self.retained.extend_from_slice(&s[..n]);
        self.missing |= n != s.len();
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
        let input = vec![b'z'; crate::output::STREAM_CAP + 1];
        let mut pipe = input.as_slice();
        let diag = drain(&mut pipe).await.unwrap();
        assert!(pipe.is_empty() && diag.truncated && diag.retained.is_empty());
        assert_eq!(diag.text(), "z".repeat(PREVIEW));
    }
    #[test]
    fn risk_floor_and_invalid_terminal() {
        let prepare = |v| {
            serde_json::from_value::<RunRequest>(v)
                .unwrap()
                .prepare(Instant::now())
                .unwrap()
                .red
        };
        assert!(prepare(
            json!({"host":"local","risk":"green","argv":["/usr/bin/systemctl","restart","example.service"]})
        ));
        assert!(!prepare(
            json!({"host":"local","risk":"green","argv":["/usr/bin/id"]})
        ));
        assert!(prepare(
            json!({"host":"local","risk":"green","language":"shell","source":"true"})
        ));
        assert!(prepare(
            json!({"host":"local","risk":"green","language":"python","source":"print(1)"})
        ));
        for argv in [
            json!(["id"]),
            json!(["/usr/bin/id", "-u"]),
            json!(["/tmp/id"]),
        ] {
            assert!(prepare(json!({"host":"local","risk":"green","argv":argv})));
        }
        assert!(prepare(
            json!({"host":"local","risk":"red","argv":["/usr/bin/id"]})
        ));
        assert!(prepare(
            json!({"host":"local","risk":"green","cwd":"/tmp","argv":["/usr/bin/id"]})
        ));
        assert!(terminal(br#"{"state":"signaled"}"#).is_err());
        assert!(terminal(br#"{"state":"exited","exit_code":255}"#).is_ok());
    }
}
