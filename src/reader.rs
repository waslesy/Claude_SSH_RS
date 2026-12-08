use crate::{config::SshConfig, pool::Pool, ssh};
use std::{
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Child,
    time::Instant,
};
static NEXT: AtomicU64 = AtomicU64::new(1);
#[path = "reader_idle.rs"]
mod idle;
pub use idle::Readers;
impl Readers {
    #[allow(clippy::too_many_arguments)]
    pub async fn read(
        &self,
        pool: &Pool,
        alias: &str,
        c: &SshConfig,
        path: &str,
        offset: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let socket = pool.socket(alias, c, deadline).await?;
        let auto = c.persistent_reader == crate::config::ReaderMode::Auto;
        if Instant::now() >= deadline {
            return Err("SSH 读取超时 (10s)".into());
        }
        let mut child = match self.take(auto) {
            Some(ch) => ch,
            None => start(socket, c)?,
        };
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut request = Vec::with_capacity(20 + path.len());
        request.extend(id.to_be_bytes());
        request.extend(offset.to_be_bytes());
        request.extend((limit as u16).to_be_bytes());
        request.extend((path.len() as u16).to_be_bytes());
        request.extend(path.as_bytes());
        let (status, data) = async {
            child.stdin.as_mut().unwrap().write_all(&request).await?;
            let r = child.stdout.as_mut().unwrap();
            let mut head = [0; 15];
            r.read_exact(&mut head).await?;
            let status = head[12];
            let n = u16::from_be_bytes([head[13], head[14]]) as usize;
            if &head[..4] != b"CSR1"
                || head[4..12] != id.to_be_bytes()
                || n > limit + 1
                || !matches!(status, 0 | 40 | 41 | 42 | 44)
                || (status != 0 && n != 0)
            {
                return Err(std::io::Error::other("invalid reader response"));
            }
            let mut bytes = vec![0; n];
            r.read_exact(&mut bytes).await?;
            Ok((status, bytes))
        }
        .await
        .map_err(|e| format!("SSH 读取通道失败（未重试）: {e}"))?;
        self.put(child, auto);
        match status {
            0 => Ok(data),
            40 => Err("远端无此文件".into()),
            41 => Err("远端文件无读取权限".into()),
            44 => Err("只支持读取普通文件".into()),
            _ => Err("远端文件读取失败".into()),
        }
    }
}
fn start(socket: &Path, c: &SshConfig) -> Result<Child, String> {
    let cmd = format!(
        "exec /usr/bin/python3 -I -S -u -c {} {}",
        ssh::quote(include_str!("reader.py")),
        idle::REMOTE_IDLE_SECS
    );
    ssh::channel(socket, c, &cmd)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())
}
