use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};
pub const STREAM_CAP: usize = 1024 * 1024;
const TTL: Duration = Duration::from_secs(600);
#[derive(Default)]
pub struct Cache(Mutex<VecDeque<Entry>>);
struct Entry {
    id: String,
    expires: Instant,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    missing: [bool; 2],
}
impl Entry {
    fn size(&self) -> usize {
        self.stdout.len() + self.stderr.len()
    }
}
impl Cache {
    pub fn insert(
        &self,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        missing: [bool; 2],
    ) -> Result<String, &'static str> {
        let id = crate::auth::pending_id()?;
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|e| e.expires > now);
        let size = stdout.len() + stderr.len();
        let mut total: usize = entries.iter().map(Entry::size).sum();
        while total + size > 10 * STREAM_CAP || entries.len() >= 128 {
            if let Some(e) = entries.pop_front() {
                total -= e.size();
            } else {
                break;
            }
        }
        entries.push_back(Entry {
            id: id.clone(),
            expires: now + TTL,
            stdout,
            stderr,
            missing,
        });
        Ok(id)
    }
    pub fn read(
        &self,
        id: &str,
        stream: Option<&str>,
        offset: u64,
        limit: usize,
    ) -> Result<Value, String> {
        if !(1..=12288).contains(&limit) {
            return Err("limit 须为 1–12288".into());
        }
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|e| e.expires > now);
        let e = entries
            .iter()
            .find(|e| e.id == id)
            .ok_or("输出不存在或已过期")?;
        let (bytes, partial) = match stream.unwrap_or("stdout") {
            "stdout" => (&e.stdout, e.missing[0]),
            "stderr" => (&e.stderr, e.missing[1]),
            _ => return Err("stream 须为 stdout 或 stderr".into()),
        };
        let start = usize::try_from(offset)
            .ok()
            .filter(|n| *n <= bytes.len())
            .ok_or("offset 超出保留范围")?;
        let mut end = (start + limit).min(bytes.len());
        let mut rest = &bytes[start..end];
        while let Err(e) = std::str::from_utf8(rest) {
            if let Some(n) = e.error_len() {
                rest = &rest[e.valid_up_to() + n..];
            } else if end < bytes.len() {
                end = end - rest.len() + e.valid_up_to();
                break;
            } else {
                break;
            }
        }
        if end == start && start < bytes.len() {
            return Err("limit 太小，无法容纳一个 UTF-8 字符".into());
        }
        let mut result = json!({"text": String::from_utf8_lossy(&bytes[start..end]), "partial": partial, "truncated": end < bytes.len() || partial, "retained_bytes": bytes.len()});
        if end < bytes.len() {
            result["next_offset"] = json!(end);
        }
        Ok(result)
    }
}
