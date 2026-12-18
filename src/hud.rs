use crate::{config::SshConfig, ssh};
use serde_json::{Value, json};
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
            "/bin/sh -c {}",
            ssh::quote(&include_str!("hud.sh").replace("\r\n", "\n"))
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
        parse(&bytes)
    }
}

#[derive(Default)]
struct Snapshot {
    time: Option<f64>,
    cpu: Option<(u64, u64)>,
    net: Option<(u64, u64)>,
}
fn counters(s: &str) -> Option<(u64, u64)> {
    let (a, b) = s.split_once(' ')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}
fn parse(bytes: &[u8]) -> Result<(Value, Value), String> {
    let mut system = json!({"os":null,"kernel":null,"arch":null,"hostname":null,"uptime_s":null,
        "cpu_model":null});
    let mut usage = json!({"cpu_percent":null,"net_rx_bps":null,"net_tx_bps":null,
        "mem_total_kb":null,"mem_available_kb":null,"load_1":null,"load_5":null,"load_15":null,
        "disk_total_kb":null,"disk_available_kb":null,"sampled_at":null});
    let mut first = Snapshot::default();
    let mut last = Snapshot::default();
    let mut snap = &mut first;
    for line in String::from_utf8_lossy(bytes).lines() {
        if line == "second" {
            snap = &mut last;
            continue;
        }
        let Some((key, val)) = line.split_once(' ') else {
            continue;
        };
        match key {
            "time" => snap.time = val.parse().ok(),
            "cpu" => snap.cpu = counters(val),
            "net" => snap.net = counters(val),
            "os" | "kernel" | "arch" | "hostname" | "cpu_model" if !val.is_empty() => {
                system[key] = json!(val)
            }
            "load_1" | "load_5" | "load_15" => usage[key] = json!(val.parse::<f64>().ok()),
            "mem_total_kb" | "mem_available_kb" | "disk_total_kb" | "disk_available_kb"
            | "sampled_at" => usage[key] = json!(val.parse::<u64>().ok()),
            _ => (),
        }
    }
    if system["kernel"].is_null() && usage["sampled_at"].is_null() {
        return Err("HUD 响应无效".into());
    }
    if let Some(t) = last.time {
        system["uptime_s"] = json!(t as u64);
    }
    if let (Some((a, b)), Some((c, d))) = (first.cpu, last.cpu)
        && c > a
        && d >= b
        && d - b <= c - a
    {
        usage["cpu_percent"] = json!(100.0 * (1.0 - (d - b) as f64 / (c - a) as f64));
    }
    if let (Some(a), Some(b), Some((rx, tx)), Some((rx2, tx2))) =
        (first.time, last.time, first.net, last.net)
        && b > a
    {
        for (key, delta) in [
            ("net_rx_bps", rx2.checked_sub(rx)),
            ("net_tx_bps", tx2.checked_sub(tx)),
        ] {
            if let Some(n) = delta {
                usage[key] = json!((n as f64 / (b - a)).round() as u64);
            }
        }
    }
    Ok((system, usage))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_model_stays_unknown() {
        let (system, _) = parse(b"kernel linux\n").unwrap();
        assert_eq!(system.get("cpu_model"), Some(&Value::Null));
    }

    #[test]
    fn rates_and_unknowns() {
        let (_,u)=parse(b"time 1\ncpu 20 10\nnet 500 100\nsecond\ntime 1.25\ncpu 40 15\nnet 2 150\nkernel linux\n").unwrap();
        assert_eq!(u["cpu_percent"], 75.0);
        assert_eq!(u["net_tx_bps"], 200);
        assert!(u["net_rx_bps"].is_null() && u["mem_available_kb"].is_null());
        assert!(parse(b"invalid").is_err());
    }
}
