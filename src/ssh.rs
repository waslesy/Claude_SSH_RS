//! Fixed read-only SSH operation. No user-supplied command or shell source.
use crate::config::SshConfig;
use std::{io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
};

pub(crate) const IO_BUDGET: Duration = Duration::from_secs(10);
const LIMIT: usize = 12 * 1024;
#[cfg(feature = "legacy-python")]
#[path = "../compat/legacy.rs"]
mod legacy;
#[cfg(feature = "legacy-python")]
pub(crate) fn legacy_worker() -> String {
    legacy::program("worker")
}

pub(crate) fn helper(c: &SshConfig, op: &str) -> String {
    // Pin the descriptor before hashing. Never replay failed native operations.
    if let Some(cmd) = native(c) {
        return if matches!(op, "upload" | "download") {
            cmd
        } else {
            format!("{cmd} {op}")
        };
    }
    #[cfg(feature = "legacy-python")]
    return legacy::program(op);
    #[cfg(not(feature = "legacy-python"))]
    String::from("exit 126;")
}
fn native(cfg: &SshConfig) -> Option<String> {
    cfg.file_helper.as_ref().map(|helper| {
        format!(
            r#"exec 3<{} || exit 126; digest=$(/usr/bin/sha256sum /proc/self/fd/3) || exit 126; test "${{digest%% *}}" = {} || exit 126; exec /proc/self/fd/3 --protocol-v1"#,
            quote(&helper.path),
            quote(&helper.sha256.to_ascii_lowercase())
        )
    })
}
pub(crate) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn validate(c: &SshConfig) -> anyhow::Result<()> {
    #[cfg(not(feature = "legacy-python"))]
    anyhow::ensure!(
        c.file_helper.as_ref().is_some_and(|h| h.worker),
        "纯原生构建需要每台 SSH 主机配置 file_helper 和 worker=true"
    );
    if let Some(helper) = &c.file_helper {
        anyhow::ensure!(
            helper.path.starts_with('/')
                && helper.path[1..]
                    .split('/')
                    .all(|s| !matches!(s, "" | "." | "..")
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
                && helper.sha256.len() == 64
                && helper.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "file_helper 需要可信绝对路径和 SHA-256"
        );
    }
    anyhow::ensure!(
        c.port != 0
            && !c.user.is_empty()
            && !c.user.starts_with('-')
            && c.user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "无效 SSH 用户或端口"
    );
    for p in [&c.identity_file, &c.known_hosts_file] {
        anyhow::ensure!(
            p.is_absolute()
                && p.to_str()
                    .is_some_and(|s| s.chars().all(|c| !c.is_whitespace()
                        && !c.is_control()
                        && !matches!(c, '%' | '$' | '\\' | '\"' | '\''))),
            "SSH 密钥和 known_hosts 必须使用不含空白或特殊字符的本机绝对路径"
        );
    }
    Ok(())
}
async fn bounded(mut r: impl AsyncRead + Unpin, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return Ok(v);
        }
        let keep = n.min(limit - v.len());
        v.extend_from_slice(&buf[..keep]);
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn read(
    pool: &crate::pool::Pool,
    alias: &str,
    c: &SshConfig,
    path: &str,
    offset: u64,
    limit: usize,
    deadline: tokio::time::Instant,
    public: bool,
    digest: bool,
) -> Result<(String, bool, Option<String>), String> {
    if !path.starts_with('/') || path.len() > 4096 || path.contains('\0') {
        return Err("需要有效的远端绝对路径".into());
    }
    if !c.identity_file.is_file() || !c.known_hosts_file.is_file() {
        return Err("配置的 SSH 私钥或 known_hosts 文件不存在或不是普通文件".into());
    }
    if limit == 0 || limit > LIMIT || offset > i64::MAX as u64 {
        return Err("无效的字节范围".into());
    }
    let mut sha = None;
    let mut bytes = if !digest
        && !public
        && matches!(
            c.persistent_reader,
            crate::config::ReaderMode::Bool(true) | crate::config::ReaderMode::Auto
        ) {
        pool.readers(alias)?
            .read(pool, alias, c, path, offset, limit, deadline)
            .await?
    } else {
        let program = helper(c, "read");
        let remote = format!(
            "{program} {} {} {} {} {}",
            quote(path),
            offset,
            limit,
            u8::from(public),
            u8::from(digest)
        );
        let cap = limit + 1 + if digest { 33 } else { 0 };
        let mut data = exchange_until(pool, alias, c, remote, None, cap, deadline, false).await?;
        if digest {
            let header = match data.first() {
                Some(b'1') if data.len() >= 33 => {
                    sha = Some(data_encoding::HEXLOWER.encode(&data[1..33]));
                    33
                }
                Some(b'0') => 1,
                _ => return Err("完整摘要响应无效".into()),
            };
            data.drain(..header);
        }
        data
    };
    let truncated = bytes.len() > limit;
    bytes.truncate(limit);
    match String::from_utf8(bytes) {
        Ok(text) => Ok((text, truncated, sha)),
        Err(e) if truncated && e.utf8_error().error_len().is_none() => {
            let end = e.utf8_error().valid_up_to();
            let mut bytes = e.into_bytes();
            bytes.truncate(end);
            Ok((String::from_utf8(bytes).unwrap(), true, sha))
        }
        Err(_) => Err("文件不是有效的 UTF-8 文本".into()),
    }
}

pub async fn exchange(
    pool: &crate::pool::Pool,
    alias: &str,
    c: &SshConfig,
    remote: String,
    input: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    exchange_until(
        pool,
        alias,
        c,
        remote,
        input,
        limit,
        tokio::time::Instant::now() + IO_BUDGET,
        false,
    )
    .await
}

/// Two-phase commit: the remote path proves its preconditions and prints READY,
/// then writes nothing until the gateway sends one GO byte.
#[allow(clippy::too_many_arguments)]
async fn exchange_until(
    pool: &crate::pool::Pool,
    alias: &str,
    c: &SshConfig,
    remote: String,
    input: Option<&[u8]>,
    limit: usize,
    deadline: tokio::time::Instant,
    handshake: bool,
) -> Result<Vec<u8>, String> {
    let socket = pool.socket(alias, c, deadline).await?;
    if tokio::time::Instant::now() >= deadline {
        return Err("SSH 读取超时 (10s)".into());
    }
    let mut cmd = channel(socket, c, &remote);
    if input.is_some() || handshake {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| format!("无法启动 OpenSSH: {e}"))?;
    let mut out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let result = tokio::time::timeout_at(deadline, async {
        let mut stdin = child.stdin.take();
        if handshake {
            let mut ready = [0; 6];
            match out.read_exact(&mut ready).await {
                Ok(_) if ready == *b"READY\n" => {
                    let mut pipe = stdin.take().unwrap();
                    pipe.write_all(&[1])
                        .await
                        .map_err(|_| io::Error::other("ssh_stream_closed"))?;
                }
                Ok(_) => return Err(io::Error::other("invalid readiness marker")),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => (),
                Err(e) => return Err(e),
            }
        }
        let send = async {
            if let Some(mut pipe) = stdin {
                pipe.write_all(input.unwrap_or_default()).await?;
            }
            Ok(())
        };
        tokio::try_join!(child.wait(), bounded(out, limit), bounded(err, 4096), send)
    })
    .await;
    let (status, bytes, stderr, ()) = match result {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            let _ = child.kill().await;
            return Err(format!("SSH 读取失败: {e}"));
        }
        Err(_) => {
            let _ = child.kill().await;
            return Err("SSH 读取超时 (10s)".into());
        }
    };
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        return Err(match status.code() {
            Some(40) => "远端无此文件",
            Some(41) => "远端文件无读取权限",
            Some(42) => "远端文件读取失败",
            Some(46) => "文件版本已变化，未修改",
            Some(47) => "旧片段不唯一或未命中，未修改",
            Some(45) => "远端搜索目录不存在",
            Some(44) => "只支持读取普通文件",
            Some(126) => "远端辅助程序无法执行或摘要不符",
            Some(127) => "远端缺少所需程序",
            Some(255)
                if stderr.contains("Host key verification failed")
                    || stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") =>
            {
                "SSH 主机指纹校验失败"
            }
            Some(255) if stderr.contains("Permission denied") => {
                "SSH 公钥认证失败（不回退到密码认证）"
            }
            _ => "SSH 连接或远端读取失败",
        }
        .into());
    }
    Ok(bytes)
}

pub(crate) fn channel(socket: &std::path::Path, c: &SshConfig, remote: &str) -> Command {
    let mut cmd = ssh_command(c, socket, false);
    cmd.arg(remote);
    cmd
}

/// Master and channel must use the same identity, host pin, and destination.
/// Only the master may connect; a missing mux socket must not open another connection.
pub(crate) fn ssh_command(c: &SshConfig, socket: &std::path::Path, master: bool) -> Command {
    let mut cmd = Command::new("/usr/bin/ssh");
    cmd.args(["-F", "/dev/null", "-S"]).arg(socket);
    if master {
        cmd.args([
            "-N",
            "-M",
            "-oServerAliveInterval=15",
            "-oServerAliveCountMax=2",
        ]);
    } else {
        cmd.args(["-T", "-oControlMaster=no", "-oProxyCommand=/bin/false"]);
    }
    cmd.args([
        "-oBatchMode=yes",
        "-oIdentitiesOnly=yes",
        "-oIdentityAgent=none",
        "-oPreferredAuthentications=publickey",
        "-oPasswordAuthentication=no",
        "-oKbdInteractiveAuthentication=no",
        "-oStrictHostKeyChecking=yes",
        "-oGlobalKnownHostsFile=/dev/null",
        "-oVerifyHostKeyDNS=no",
        "-oUpdateHostKeys=no",
        "-oConnectTimeout=5",
        "-oConnectionAttempts=1",
        "-oClearAllForwardings=yes",
    ])
    .arg(format!(
        "-oUserKnownHostsFile={}",
        c.known_hosts_file.display()
    ))
    .arg("-i")
    .arg(&c.identity_file)
    .arg("-p")
    .arg(c.port.to_string())
    .arg("-l")
    .arg(&c.user)
    .arg("--")
    .arg(c.address.to_string())
    .env("LC_ALL", "C")
    .env_remove("SSH_AUTH_SOCK")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    cmd
}

pub struct Edit<'a> {
    pub path: &'a str,
    pub sha256: &'a str,
    pub old: &'a str,
    pub new: &'a str,
}

pub async fn edit(
    pool: &crate::pool::Pool,
    alias: &str,
    c: &SshConfig,
    req: &Edit<'_>,
) -> Result<serde_json::Value, String> {
    let Edit {
        old,
        new,
        sha256: digest,
        path,
    } = *req;
    if old.is_empty()
        || old.len() + new.len() > 8192
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        || !path.starts_with('/')
        || [path, old, new].iter().any(|s| s.contains('\0'))
    {
        return Err("无效编辑请求".into());
    }
    let program = helper(c, "edit");
    let cmd = format!(
        "{program} {} {} {} {}",
        quote(path),
        quote(digest),
        quote(old),
        quote(new)
    );
    let bytes = exchange_until(
        pool,
        alias,
        c,
        cmd,
        None,
        LIMIT + 1,
        tokio::time::Instant::now() + IO_BUDGET,
        true,
    )
    .await?;
    serde_json::from_slice(&bytes).map_err(|_| "未确认编辑终态，请重新读取文件".into())
}
