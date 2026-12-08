//! One foreground OpenSSH master per configured alias. Only the handshake is serialized.
use crate::config::{Config, SshConfig};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::Child,
    sync::Mutex,
    time::{Instant, sleep},
};

#[derive(Debug)]
struct Slot {
    socket: PathBuf,
    master: Mutex<Option<Child>>,
    readers: crate::reader::Readers,
}
#[derive(Debug)]
pub struct Pool {
    root: PathBuf,
    slots: HashMap<String, Slot>,
}
impl Pool {
    pub fn new(cfg: &Config) -> anyhow::Result<Self> {
        let tmp = std::process::Command::new("/usr/bin/mktemp")
            .args(["-d", "/tmp/claude-ssh-XXXXXXXXXX"])
            .output()?;
        anyhow::ensure!(
            tmp.status.success(),
            "cannot create private SSH socket directory"
        );
        let root = PathBuf::from(std::str::from_utf8(&tmp.stdout)?.trim_end());
        let slots = cfg
            .hosts
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (
                    h.alias.clone(),
                    Slot {
                        socket: root.join(i.to_string()),
                        master: Mutex::new(None),
                        readers: Default::default(),
                    },
                )
            })
            .collect();
        Ok(Self { root, slots })
    }
    pub async fn socket(
        &self,
        alias: &str,
        c: &SshConfig,
        deadline: Instant,
    ) -> Result<&Path, String> {
        let slot = self.slots.get(alias).ok_or("未知别名")?;
        let mut guard = tokio::time::timeout_at(deadline, slot.master.lock())
            .await
            .map_err(|_| "连接等待超时")?;
        if let Some(child) = guard.as_mut()
            && child.try_wait().map_err(|e| e.to_string())?.is_none()
            && slot.socket.exists()
        {
            return Ok(&slot.socket);
        }
        if let Some(mut old) = guard.take() {
            let _ = old.kill().await;
        }
        if slot.socket.exists() {
            std::fs::remove_file(&slot.socket).map_err(|e| e.to_string())?;
        }
        let mut cmd = crate::ssh::ssh_command(c, &slot.socket, true);
        cmd.stdout(Stdio::null());
        if Instant::now() >= deadline {
            return Err("SSH 建连超时".into());
        }
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        loop {
            if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                let o = child.wait_with_output().await.map_err(|e| e.to_string())?;
                let s = String::from_utf8_lossy(&o.stderr);
                return Err(if s.contains("Host key verification failed")
                    || s.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
                {
                    "SSH 主机指纹校验失败"
                } else if s.contains("Permission denied") {
                    "SSH 公钥认证失败"
                } else {
                    "SSH 建连失败"
                }
                .into());
            }
            if slot.socket.exists() {
                *guard = Some(child);
                return Ok(&slot.socket);
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                return Err("SSH 建连超时".into());
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
    pub fn readers(&self, alias: &str) -> Result<&crate::reader::Readers, String> {
        self.slots
            .get(alias)
            .map(|s| &s.readers)
            .ok_or_else(|| "未知别名".into())
    }
    pub async fn existing(&self, alias: &str) -> Option<&Path> {
        let slot = self.slots.get(alias)?;
        let mut guard = slot.master.try_lock().ok()?;
        let c = guard.as_mut()?;
        (c.try_wait().ok()?.is_none() && slot.socket.exists()).then_some(slot.socket.as_path())
    }
    pub async fn shutdown(&self) {
        for slot in self.slots.values() {
            if let Some(mut c) = slot.master.lock().await.take() {
                let _ = c.kill().await;
            }
        }
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        for s in self.slots.values() {
            let _ = std::fs::remove_file(&s.socket);
        }
        let _ = std::fs::remove_dir(&self.root);
    }
}
