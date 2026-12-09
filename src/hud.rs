use crate::{config::SshConfig, ssh};
use serde_json::Value;
use std::{path::Path, time::Duration};
use tokio::{io::AsyncReadExt, sync::Semaphore, time::timeout};

pub struct Hud(Semaphore);

impl Default for Hud {
    fn default() -> Self {
        Self(Semaphore::new(2))
    }
}

impl Hud {
    pub async fn sample(&self, socket: &Path, cfg: &SshConfig) -> Result<(Value, Value), String> {
        let _permit = self.0.try_acquire().map_err(|_| "HUD 忙")?;
        let cmd = format!(
            "/usr/bin/python3 -I -c {}",
            ssh::quote(include_str!("hud.py"))
        );
        let mut child = ssh::channel(socket, cfg, &cmd)
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut out = child.stdout.take().unwrap().take(8193);
        let mut bytes = Vec::new();
        let status = timeout(Duration::from_secs(5), async {
            out.read_to_end(&mut bytes).await?;
            drop(out);
            child.wait().await
        })
        .await
        .map_err(|_| "HUD 超时")?
        .map_err(|e| e.to_string())?;
        if !status.success() || bytes.len() > 8192 {
            return Err("HUD 采样失败".into());
        }
        let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| "HUD 响应无效")?;
        if !value["system"].is_object() || !value["usage"].is_object() {
            return Err("HUD 数据不完整".into());
        }
        Ok((value["system"].take(), value["usage"].take()))
    }
}
