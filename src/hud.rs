use crate::{config::SshConfig, ssh};
use serde_json::Value;
use std::{
    collections::HashMap,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, time::timeout};

struct Sample {
    at: Instant,
    system: Value,
    usage: Value,
}
#[derive(Default)]
pub struct Hud {
    samples: Mutex<HashMap<String, Sample>>,
    slots: tokio::sync::OnceCell<tokio::sync::Semaphore>,
}
impl Hud {
    pub fn recent(&self, alias: &str) -> Option<(Value, Value)> {
        let samples = self.samples.lock().unwrap();
        let s = samples
            .get(alias)
            .filter(|s| s.at.elapsed() < Duration::from_secs(60))?;
        Some((s.system.clone(), s.usage.clone()))
    }
    pub async fn sample(&self, alias: &str, socket: &Path, cfg: &SshConfig) -> Result<(), String> {
        let slots = self
            .slots
            .get_or_init(|| async { tokio::sync::Semaphore::new(2) })
            .await;
        let _permit = slots.try_acquire().map_err(|_| "HUD 忙")?;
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
        self.samples.lock().unwrap().insert(
            alias.into(),
            Sample {
                at: Instant::now(),
                system: value["system"].take(),
                usage: value["usage"].take(),
            },
        );
        Ok(())
    }
}
