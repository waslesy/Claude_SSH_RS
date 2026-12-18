//! Linux file helper, opt-in per SSH host. No network or shell.
mod access;
mod worker;
use anyhow::{Result, bail, ensure};
use rustix::fs::{self, AtFlags, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
const BLOCK: usize = 65536;
const BATCH: usize = 64 * BLOCK;
const LIMIT: u64 = 1024 * 1024 * 1024;
fn header(v: Value) -> Result<()> {
    let s = serde_json::to_vec(&v)?;
    ensure!(s.len() <= 256);
    let mut buf = [b' '; 256];
    buf[..s.len()].copy_from_slice(&s);
    let mut out = io::stdout().lock();
    out.write_all(&buf)?;
    out.flush()?;
    Ok(())
}
struct Target<'a> {
    dir: File,
    name: &'a str,
}
impl<'a> Target<'a> {
    fn open(path: &'a str) -> Result<Self> {
        ensure!(
            path.starts_with('/') && path[1..].split('/').all(|p| !matches!(p, "" | "." | ".."))
        );
        let parent = Path::new(path).parent().unwrap();
        let fd = fs::openat2(
            fs::CWD,
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        Ok(Self {
            dir: fd.into(),
            name: path.rsplit('/').next().unwrap(),
        })
    }
    fn file(&self, name: &str, opts: OFlags) -> Result<File> {
        let f = File::from(fs::openat(
            &self.dir,
            name,
            opts | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        ensure!(f.metadata()?.is_file());
        Ok(f)
    }
    fn sync_dir(&self) -> Result<()> {
        File::from(fs::openat(
            &self.dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?)
        .sync_all()?;
        Ok(())
    }
    fn remove(&self, name: &str) -> Result<()> {
        match fs::unlinkat(&self.dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
    fn verify(&self, tag: &str) -> Result<()> {
        ensure!(version(&self.file(self.name, OFlags::RDONLY)?)? == tag);
        Ok(())
    }
    fn download(&self) -> Result<()> {
        let mut f = self.file(self.name, OFlags::RDONLY)?;
        let tag = version(&f)?;
        let size = f.metadata()?.len();
        header(json!({"total":size,"version":tag}))?;
        let mut line = String::new();
        io::stdin().lock().take(64).read_line(&mut line)?;
        let (a, b) = line
            .trim()
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("range"))?;
        let start = a.parse::<u64>()?;
        let end = b.parse::<u64>()?;
        ensure!(start <= end && end <= size);
        self.verify(&tag)?;
        f.seek(SeekFrom::Start(start))?;
        let mut out = io::stdout().lock();
        let mut left = end - start;
        let mut buf = [0; BLOCK];
        while left > 0 {
            let n = left.min(BLOCK as u64) as usize;
            f.read_exact(&mut buf[..n])?;
            self.verify(&tag)?;
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        out.flush()?;
        self.verify(&tag)
    }
    fn conflict(&self) -> Result<Option<Value>> {
        match fs::statat(&self.dir, self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => Ok(Some(
                json!({"error":if fs::FileType::from_raw_mode(s.st_mode)==fs::FileType::Directory {"destination_directory"}else{"destination_exists"}}),
            )),
            Err(Errno::NOENT) => {
                fs::accessat(
                    &self.dir,
                    ".",
                    fs::Access::WRITE_OK | fs::Access::EXEC_OK,
                    AtFlags::EACCESS,
                )?;
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }
}
fn version(f: &File) -> Result<String> {
    let m = f.metadata()?;
    Ok(format!(
        "{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
        m.ctime() as i128 * 1_000_000_000 + m.ctime_nsec() as i128
    ))
}
fn digest(f: &mut File, size: u64) -> Result<String> {
    f.rewind()?;
    let mut h = Sha256::new();
    let mut buf = [0; BLOCK];
    let mut left = size;
    while left > 0 {
        let n = left.min(BLOCK as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        h.update(Sha256::digest(&buf[..n]));
        left -= n as u64;
    }
    Ok(data_encoding::HEXLOWER.encode(&h.finalize()))
}
struct Frame<'a> {
    offset: u64,
    total: u64,
    identity: &'a str,
    body: &'a [u8],
}
fn apply(path: &str, ticket: &str, mode: &str, frame: Option<Frame<'_>>) -> Result<Value> {
    let mut linked = false;
    match apply_inner(path, ticket, mode, frame, &mut linked) {
        Err(e) if !linked => {
            let errno = e.downcast_ref::<Errno>().copied().or_else(|| {
                e.downcast_ref::<io::Error>()
                    .and_then(|err| err.raw_os_error().map(Errno::from_raw_os_error))
            });
            let error = match errno {
                Some(Errno::NOSPC | Errno::DQUOT) => "storage_full",
                Some(Errno::ACCESS | Errno::PERM | Errno::ROFS) => "permission_denied",
                Some(Errno::AGAIN) => "busy",
                Some(Errno::EXIST) if mode == "stream" => "destination_exists",
                _ => return Err(e),
            };
            Ok(json!({"error":error}))
        }
        result => result,
    }
}
fn apply_inner(
    path: &str,
    ticket: &str,
    mode: &str,
    frame: Option<Frame<'_>>,
    linked: &mut bool,
) -> Result<Value> {
    let t = match Target::open(path) {
        Ok(t) => t,
        Err(e) => match e.downcast_ref::<Errno>().copied() {
            Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {
                return Ok(json!({"error":"invalid_parent"}));
            }
            _ => return Err(e),
        },
    };
    let part = format!(".claude-ssh-{ticket}.part");
    let receipt = format!("{part}.done");
    if mode == "clean" {
        t.remove(&part)?;
        t.remove(&receipt)?;
        return Ok(json!({"done":true}));
    }
    match t.file(&receipt, OFlags::RDONLY) {
        Ok(f) => {
            ensure!(f.metadata()?.len() == 0);
            return Ok(match frame {
                Some(q) => json!({"done":true,"offset":q.total}),
                None => json!({"done":true}),
            });
        }
        Err(e) if e.downcast_ref() == Some(&Errno::NOENT) => (),
        Err(e) => return Err(e),
    }
    let opts = match &frame {
        None => OFlags::RDONLY,
        Some(q) if q.offset == 0 => OFlags::RDWR | OFlags::CREATE,
        _ => OFlags::RDWR,
    };
    if opts.contains(OFlags::CREATE)
        && let Some(v) = t.conflict()?
    {
        return Ok(v);
    }
    let mut file = match t.file(&part, opts) {
        Ok(f) => f,
        Err(e) if frame.is_none() && e.downcast_ref() == Some(&Errno::NOENT) => {
            return Ok(t.conflict()?.unwrap_or(json!({"offset":0})));
        }
        Err(e) => return Err(e),
    };
    fs::flock(
        &file,
        if frame.is_some() {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        },
    )?;
    let m = file.metadata()?;
    let size = m.len();
    if m.nlink() > 1 {
        let dest = fs::statat(&t.dir, t.name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(dest.st_dev == m.dev() && dest.st_ino == m.ino());
        return Ok(json!({"done":true,"offset":size}));
    }
    ensure!(m.nlink() == 1);
    if let Some(v) = t.conflict()? {
        return Ok(v);
    }
    let Some(q) = frame else {
        file.sync_all()?;
        return Ok(json!({"offset":size,"persisted":size}));
    };
    if size != q.offset {
        return Ok(json!({"error":"offset_conflict","offset":size}));
    }
    file.seek(SeekFrom::Start(size))?;
    file.write_all(q.body)?;
    file.sync_all()?;
    let at = size + q.body.len() as u64;
    if at == q.total {
        let tag = version(&file)?;
        let actual = digest(&mut file, at)?;
        ensure!(
            file.metadata()?.len() == at
                && file.metadata()?.nlink() == 1
                && version(&t.file(&part, OFlags::RDONLY)?)? == tag
        );
        if !actual.eq_ignore_ascii_case(q.identity) {
            t.remove(&part)?;
            return Ok(json!({"error":"checksum_mismatch","offset":0,"persisted":0}));
        }
        fs::linkat(&t.dir, part.as_str(), &t.dir, t.name, AtFlags::empty())?;
        // After link, all failures require a status query; never suggest replay.
        *linked = true;
        t.sync_dir()?;
        t.file(&receipt, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?
            .sync_all()?;
        t.sync_dir()?;
        t.remove(&part)?;
    }
    Ok(json!({"offset":at,"persisted":at,"done":at==q.total}))
}
// Read only the requested bytes, so a buffered read cannot hide a later frame from poll.
fn receive(mut dst: &mut [u8], deadline: std::time::Instant, between_frames: bool) -> Result<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let stdin = io::stdin();
    let mut clean_eof = between_frames;
    while !dst.is_empty() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let timeout = Timespec {
            tv_sec: remaining.as_secs() as _,
            tv_nsec: remaining.subsec_nanos() as _,
        };
        if remaining.is_zero()
            || poll(&mut [PollFd::new(&stdin, PollFlags::IN)], Some(&timeout))? == 0
        {
            ensure!(clean_eof, "partial upload frame timed out");
            return Ok(false);
        }
        let n = rustix::io::read(&stdin, &mut *dst)?;
        if n == 0 {
            ensure!(clean_eof, "partial upload frame");
            return Ok(false);
        }
        clean_eof = false;
        dst = &mut dst[n..];
    }
    Ok(true)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args = args
        .strip_prefix(&[String::from("--protocol-v1")])
        .unwrap_or(&args);
    if args.first().is_some_and(|s| s == "worker") {
        return worker::run(args);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("read" | "reader" | "edit")
    ) {
        access::run(args)
    }
    if let [path] = args {
        return Target::open(path)?.download();
    }
    let [path, ticket, mode, rest @ ..] = args else {
        bail!("arguments")
    };
    ensure!(
        !ticket.is_empty()
            && ticket.len() <= 128
            && ticket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    if matches!(mode.as_str(), "status" | "clean") {
        println!("{}", apply(path, ticket, mode, None)?);
        return Ok(());
    }
    ensure!(mode == "stream" && rest.len() == 2);
    let total = rest[1].parse::<u64>()?;
    ensure!(total <= LIMIT);
    let mut buf = Vec::new();
    let mut h = [0; 12];
    loop {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        if !receive(&mut h, deadline, true)? {
            break;
        }
        let offset = u64::from_be_bytes(h[..8].try_into()?);
        let size = u32::from_be_bytes(h[8..].try_into()?) as usize;
        ensure!(
            offset <= total
                && size <= BATCH
                && size as u64 <= total - offset
                && (size as u64 == total - offset
                    || size == BLOCK
                    || (size >= 4 * BLOCK && size.is_multiple_of(BLOCK)))
        );
        if buf.len() < size {
            buf.resize(size, 0);
        }
        receive(&mut buf[..size], deadline, false)?;
        let v = apply(
            path,
            ticket,
            mode,
            Some(Frame {
                offset,
                total,
                identity: &rest[0],
                body: &buf[..size],
            }),
        )?;
        header(v)?;
        if offset + size as u64 == total {
            break;
        }
    }
    Ok(())
}
