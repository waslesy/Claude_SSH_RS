use super::*;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::os::unix::fs::MetadataExt;
const MAX: usize = 1 << 20;
const PAGE: usize = 12288;
fn reject(code: i32) -> anyhow::Error {
    anyhow::anyhow!(code)
}
fn status(e: &anyhow::Error) -> i32 {
    if let Some(c) = e.downcast_ref::<i32>() {
        return *c;
    }
    match e
        .downcast_ref::<Errno>()
        .map(|x| x.raw_os_error())
        .or_else(|| {
            e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
        }) {
        Some(2) => 40,
        Some(1 | 13) => 41,
        Some(40 | 20) => 44,
        _ => 42,
    }
}
fn public(path: &str) -> Result<File> {
    let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut f = File::from(fs::open("/", dir, Mode::empty())?);
    let mut parts = path[1..].split('/').peekable();
    while let Some(part) = parts.next() {
        let n = part.to_lowercase();
        if n.is_empty()
            || n.starts_with('.')
            || matches!(
                n.as_str(),
                "secrets" | "credentials" | "shadow" | "private" | "keys"
            )
            || ["id_", "auth.log", "secure", "btmp", "wtmp"]
                .iter()
                .any(|p| n.starts_with(p))
            || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".env"]
                .iter()
                .any(|p| n.ends_with(p))
        {
            return Err(reject(41));
        }
        let folder = parts.peek().is_some();
        let opts = if folder {
            dir
        } else {
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY
        };
        f = File::from(fs::openat(&f, part, opts, Mode::empty())?);
        let m = f.metadata()?;
        if if folder {
            m.mode() & 1 == 0
        } else {
            !m.is_file() || m.nlink() != 1 || m.mode() & 4 == 0
        } {
            return Err(reject(41));
        }
    }
    Ok(f)
}
fn read(path: &str, offset: u64, count: usize, strict: bool, hash: bool) -> Result<Vec<u8>> {
    ensure!(
        path.starts_with('/')
            && path.len() <= 4096
            && (1..=PAGE).contains(&count)
            && offset <= i64::MAX as u64
            && (!hash || offset == 0)
    );
    let mut f = if strict {
        public(path)?
    } else {
        if !std::fs::metadata(path)?.is_file() {
            return Err(reject(44));
        }
        let mut flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
        if path == "/usr/lib/os-release" {
            flags |= OFlags::NOFOLLOW;
        }
        File::from(fs::open(path, flags, Mode::empty())?)
    };
    if !f.metadata()?.is_file() {
        return Err(reject(44));
    }
    let before = f.metadata()?;
    f.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    (&mut f)
        .take(if hash { MAX + 1 } else { count + 1 } as u64)
        .read_to_end(&mut data)?;
    if !hash {
        return Ok(data);
    }
    let m = std::fs::metadata(path)?;
    if (
        before.dev(),
        before.ino(),
        before.len(),
        before.ctime(),
        before.ctime_nsec(),
    ) != (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
    {
        return Err(reject(46));
    }
    let mut out = vec![b'0'];
    if data.len() <= MAX {
        out[0] = b'1';
        out.extend(Sha256::digest(&data));
    }
    out.extend(data.into_iter().take(count + 1));
    Ok(out)
}
fn reader(seconds: i64) -> Result<()> {
    ensure!((1..=60).contains(&seconds));
    let input = io::stdin();
    let mut out = io::stdout().lock();
    let mut buf = [0u8; 4116];
    loop {
        // Do not buffer past a frame: the next request may already be in the pipe.
        let mut at = 0;
        let mut end = 20;
        while at < end {
            if poll(
                &mut [PollFd::new(&input, PollFlags::IN)],
                Some(&Timespec {
                    tv_sec: seconds,
                    tv_nsec: 0,
                }),
            )? == 0
            {
                return Ok(());
            }
            let n = rustix::io::read(&input, &mut buf[at..end])?;
            if n == 0 {
                return Ok(());
            }
            at += n;
            if at == 20 {
                let len = u16::from_be_bytes([buf[18], buf[19]]) as usize;
                ensure!((1..=4096).contains(&len));
                end += len;
            }
        }
        let offset = u64::from_be_bytes(buf[8..16].try_into()?);
        let count = u16::from_be_bytes([buf[16], buf[17]]) as usize;
        let path = std::str::from_utf8(&buf[20..end])?;
        ensure!(
            (1..=PAGE).contains(&count)
                && offset <= i64::MAX as u64
                && path.starts_with('/')
                && !path.contains('\0')
        );
        let (code, data) = match read(path, offset, count, false, false) {
            Ok(d) => (0, d),
            Err(e) => (status(&e) as u8, vec![]),
        };
        out.write_all(b"CSR1")?;
        out.write_all(&buf[..8])?;
        out.write_all(&[code])?;
        out.write_all(&(data.len() as u16).to_be_bytes())?;
        out.write_all(&data)?;
        out.flush()?;
    }
}
fn edit(path: &str, expected: &str, old: &str, new: &str) -> Result<()> {
    let t = Target::open(path)?;
    let mut f = t.file(t.name, OFlags::RDONLY)?;
    fs::flock(&f, FlockOperation::NonBlockingLockExclusive)?;
    let tag = version(&f)?;
    let m = f.metadata()?;
    if m.len() > MAX as u64 {
        return Err(reject(49));
    }
    if m.nlink() != 1 || m.mode() & 0o7000 != 0 || fs::flistxattr_query(&f)? != 0 {
        return Err(reject(44));
    }
    let mut bytes = Vec::new();
    (&mut f).take(MAX as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX || data_encoding::HEXLOWER.encode(&Sha256::digest(&bytes)) != expected {
        return Err(reject(46));
    }
    let text = std::str::from_utf8(&bytes)?;
    let start = text.find(old).ok_or_else(|| reject(47))?;
    if old.is_empty() || text[start + old.chars().next().unwrap().len_utf8()..].contains(old) {
        return Err(reject(47));
    }
    let line = 1 + text[..start].bytes().filter(|b| *b == b'\n').count();
    let result = text.replacen(old, new, 1);
    println!("READY");
    io::stdout().flush()?;
    let mut go = [0];
    if io::stdin().read_exact(&mut go).is_err() || go != [1] {
        return Err(reject(48));
    }
    let check = || -> Result<()> {
        if version(&f)? != tag || Target::open(path).and_then(|cur| cur.verify(&tag)).is_err() {
            return Err(reject(46));
        }
        Ok(())
    };
    check()?;
    if result != text {
        let dir = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&t.dir));
        let mut tmp = tempfile::Builder::new()
            .prefix(".claude-edit-")
            .tempfile_in(&dir)?;
        tmp.write_all(result.as_bytes())?;
        let st = fs::fstat(&f)?;
        fs::fchown(
            &tmp,
            Some(fs::Uid::from_raw(st.st_uid)),
            Some(fs::Gid::from_raw(st.st_gid)),
        )?;
        fs::fchmod(&tmp, Mode::from_raw_mode(m.mode() & 0o777))?;
        ensure!(fs::flistxattr_query(&tmp)? == 0);
        tmp.as_file().sync_all()?;
        check()?;
        tmp.persist(Path::new(&dir).join(t.name))?;
        t.sync_dir()?;
    }
    println!(
        "{}",
        json!({"line":line,"changed":result!=text,"sha256":data_encoding::HEXLOWER.encode(&Sha256::digest(result.as_bytes()))})
    );
    Ok(())
}
pub fn run(args: &[String]) -> ! {
    fn dispatch(args: &[String]) -> Result<()> {
        match args {
            [op, p, o, n, s, h] if op == "read" => {
                io::stdout().write_all(&read(p, o.parse()?, n.parse()?, s == "1", h == "1")?)?
            }
            [op, secs] if op == "reader" => reader(secs.parse()?)?,
            [op, p, hash, a, b] if op == "edit" => edit(p, hash, a, b)?,
            _ => bail!("protocol"),
        }
        Ok(())
    }
    std::process::exit(dispatch(args).err().as_ref().map_or(0, status))
}
