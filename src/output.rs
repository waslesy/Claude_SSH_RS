use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    sync::Mutex,
    time::{Duration, Instant},
};
const MEMORY_CAP: usize = 1024 * 1024;
const STREAM_CAP: usize = 3 * 1024 * 1024;
const CACHE_CAP: usize = 10 * 1024 * 1024;

#[derive(Default)]
pub struct Stream {
    memory: Vec<u8>,
    file: Option<File>,
    len: usize,
    pub missing: bool,
}
impl Stream {
    pub fn memory(&self) -> &[u8] {
        &self.memory
    }
    pub fn push(&mut self, bytes: &[u8]) {
        self.push_bounded(bytes, STREAM_CAP);
    }
    fn push_bounded(&mut self, bytes: &[u8], cap: usize) {
        if self.missing || bytes.is_empty() {
            return;
        }
        let n = bytes.len().min(cap.saturating_sub(self.len));
        if n != 0 && self.append(&bytes[..n]).is_err() {
            self.missing = true;
            return;
        }
        self.len += n;
        self.missing = n != bytes.len();
    }
    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            file.write_all(bytes)?;
        } else if self.len + bytes.len() > MEMORY_CAP {
            // Unlinked spool has no name to leak or clean up after a process crash.
            let id = crate::auth::pending_id().map_err(io::Error::other)?;
            let path = std::env::temp_dir().join(format!("claude-ssh-output-{id}"));
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            std::fs::remove_file(path)?;
            file.write_all(&self.memory)?;
            file.write_all(bytes)?;
            self.file = Some(file);
            self.memory = Vec::new();
        } else {
            self.memory.extend_from_slice(bytes);
        }
        Ok(())
    }
    fn read(&self, start: usize, end: usize) -> io::Result<Vec<u8>> {
        if let Some(file) = &self.file {
            let mut bytes = vec![0; end - start];
            file.read_exact_at(&mut bytes, start as u64)?;
            Ok(bytes)
        } else {
            Ok(self.memory[start..end].to_vec())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn red_output_checks_its_origin_host_before_reading() {
        let cache = Cache::default();
        let mut out = Stream::default();
        out.push(b"fixture-only");
        let id = cache.insert(out, Stream::default(), [false; 2], Some("fixture".into())).unwrap();
        assert_eq!(cache.read(&id, None, 0, 12, |_| Err("red_window_required".into())),
                   Err("red_window_required".into()));
        let page = cache.read(&id, None, 0, 12, |host| {
            assert_eq!(host, "fixture");
            Ok(())
        }).unwrap();
        assert_eq!(page["text"], "fixture-only");
    }

    #[test]
    fn spill_keeps_prefix_and_small_quota_marks_only_the_limited_stream() {
        let mut out = Stream::default();
        let prefix = vec![b'A'; MEMORY_CAP];
        out.push(&prefix);
        out.push(b"TAIL");
        assert!(out.memory().is_empty());
        assert_eq!(out.read(0, MEMORY_CAP).unwrap(), prefix);
        let mut err = Stream::default();
        err.push_bounded(b"abcdef", 3);
        err.push_bounded(b"ignored", 3);
        let missing = [out.missing, err.missing];
        let cache = Cache::default();
        let id = cache.insert(out, err, missing, None).unwrap();
        let tail = cache
            .read(&id, Some("stdout"), MEMORY_CAP as u64, 12, |_| Ok(()))
            .unwrap();
        assert_eq!(tail["text"], "TAIL");
        assert_eq!(tail["partial"], false);
        let err = cache.read(&id, Some("stderr"), 0, 12, |_| Ok(())).unwrap();
        assert_eq!(err["text"], "abc");
        assert_eq!(err["partial"], true);
    }
}

const TTL: Duration = Duration::from_secs(600);
#[derive(Default)]
pub struct Cache(Mutex<VecDeque<Entry>>);
struct Entry {
    red_host: Option<String>,
    id: String,
    expires: Instant,
    stdout: Stream,
    stderr: Stream,
    missing: [bool; 2],
}
impl Entry {
    fn size(&self) -> usize {
        self.stdout.len + self.stderr.len
    }
}
impl Cache {
    pub fn insert(
        &self,
        stdout: Stream,
        stderr: Stream,
        missing: [bool; 2],
        red_host: Option<String>,
    ) -> Result<String, &'static str> {
        let id = crate::auth::pending_id()?;
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|e| e.expires > now);
        let size = stdout.len + stderr.len;
        let mut total: usize = entries.iter().map(Entry::size).sum();
        while total + size > CACHE_CAP || entries.len() >= 128 {
            if let Some(e) = entries.pop_front() {
                total -= e.size();
            } else {
                break;
            }
        }
        entries.push_back(Entry {
            red_host,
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
        allow_red: impl FnOnce(&str) -> Result<(), String>,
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
        if let Some(host) = &e.red_host {
            allow_red(host)?;
        }
        let (bytes, partial) = match stream.unwrap_or("stdout") {
            "stdout" => (&e.stdout, e.missing[0]),
            "stderr" => (&e.stderr, e.missing[1]),
            _ => return Err("stream 须为 stdout 或 stderr".into()),
        };
        let retained = bytes.len;
        let start = usize::try_from(offset)
            .ok()
            .filter(|n| *n <= retained)
            .ok_or("offset 超出保留范围")?;
        let mut end = (start + limit).min(retained);
        let page = bytes.read(start, end).map_err(|_| "无法读取保留的输出")?;
        let mut rest = page.as_slice();
        while let Err(e) = std::str::from_utf8(rest) {
            if let Some(n) = e.error_len() {
                rest = &rest[e.valid_up_to() + n..];
            } else if end < retained {
                end = end - rest.len() + e.valid_up_to();
                break;
            } else {
                break;
            }
        }
        if end == start && start < retained {
            return Err("limit 太小，无法容纳一个 UTF-8 字符".into());
        }
        let mut result = json!({"text": String::from_utf8_lossy(&page[..end-start]), "partial": partial, "truncated": end < retained || partial, "retained_bytes": retained});
        if end < retained {
            result["next_offset"] = json!(end);
        }
        Ok(result)
    }
}
