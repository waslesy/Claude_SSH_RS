use super::*;
use std::{
    fs as sys,
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
    thread,
};

fn verify(sandbox: bool) -> Result<()> {
    let group = sys::read_to_string("/proc/self/cgroup")?;
    let group = group
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| anyhow::anyhow!("cgroup v2 required"))?;
    ensure!(
        group.ends_with("/claude-ssh-task.service")
            && !group.contains("..")
            && !group.starts_with('/')
    );
    let dir = Path::new("/sys/fs/cgroup").join(group);
    let cpu = sys::read_to_string(dir.join("cpu.max"))?;
    let mut words = cpu.split_whitespace();
    let quota = words.next().unwrap_or("").parse::<u64>()?;
    let period = words.next().unwrap_or("").parse::<u64>()?;
    let limit =
        |name: &str| -> Result<u64> { Ok(sys::read_to_string(dir.join(name))?.trim().parse()?) };
    ensure!(
        quota > 0
            && quota <= period
            && (1..=256 * 1024 * 1024).contains(&limit("memory.max")?)
            && limit("memory.swap.max")? == 0
    );
    if !sandbox {
        return Ok(());
    }
    let status = sys::read_to_string("/proc/self/status")?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or("")
            .trim()
    };
    ensure!(
        field("Uid:")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .parse::<u32>()?
            > 0
            && u64::from_str_radix(field("CapEff:"), 16)? == 0
            && field("NoNewPrivs:") == "1"
            && field("Seccomp:") == "2"
    );
    let readonly = |p: &Path| -> Result<()> {
        ensure!(
            fs::statvfs(p)?
                .f_flag
                .contains(fs::StatVfsMountFlags::RDONLY)
        );
        Ok(())
    };
    for p in ["/", "/run", "/dev/shm", "/sys/fs/cgroup"] {
        readonly(Path::new(p))?;
    }
    if let Some(work) = std::env::var_os("CLAUDE_WORK") {
        let work = Path::new(&work);
        ensure!(sys::symlink_metadata("/source")?.is_dir());
        readonly(Path::new("/source"))?;
        if Path::new("/vendor").try_exists()? {
            readonly(Path::new("/vendor"))?;
        }
        let flags = fs::statvfs(work)?.f_flag;
        ensure!(!flags.intersects(fs::StatVfsMountFlags::RDONLY | fs::StatVfsMountFlags::NOEXEC));
        fs::access(work, fs::Access::WRITE_OK | fs::Access::EXEC_OK)?;
    }
    match sys::symlink_metadata("/logs") {
        Ok(m) => {
            ensure!(m.is_dir());
            readonly(Path::new("/logs"))?;
            for item in sys::read_dir("/logs")? {
                let item = item?;
                ensure!(item.file_type()?.is_file());
                readonly(&item.path())?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    ensure!(
        sys::read_to_string("/proc/self/net/dev")?
            .lines()
            .skip(2)
            .all(|l| l.split(':').next().unwrap_or("").trim() == "lo")
    );
    Ok(())
}
fn send(tag: u8, data: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[tag])?;
    out.write_all(&(data.len() as u32).to_be_bytes())?;
    out.write_all(data)?;
    out.flush()
}
fn pump(mut r: impl Read, tag: u8) -> io::Result<()> {
    let mut buf = [0; 4096];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        send(tag, &buf[..n])?;
    }
}
fn failed() -> Result<()> {
    send(b'T',br#"{"state":"not_started","reason":"exec_failed","detail":"executable or working directory unavailable"}"#)?;
    Ok(())
}
fn serve() -> Result<()> {
    send(b'R', &[])?;
    let mut input = io::stdin();
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    ensure!((1..=12288).contains(&size));
    let mut body = vec![0; size];
    input.read_exact(&mut body)?;
    let spec: Value = serde_json::from_slice(&body)?;
    let argv: Vec<String> = serde_json::from_value(spec["argv"].clone())?;
    let cwd: Option<String> = serde_json::from_value(spec["cwd"].clone())?;
    let len: usize = serde_json::from_value(spec["source_len"].clone())?;
    ensure!(len <= 65536 && !argv.is_empty() && !argv[0].is_empty());
    let mut source = vec![0; len];
    input.read_exact(&mut source)?;
    if let Some(dir) = cwd
        && std::env::set_current_dir(dir).is_err()
    {
        return failed();
    }
    let executable = |p: &Path| p.is_file() && fs::access(p, fs::Access::EXEC_OK).is_ok();
    let ok = if argv[0].contains('/') {
        executable(Path::new(&argv[0]))
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .any(|d| executable(&d.join(&argv[0])))
    };
    if !ok {
        return failed();
    }
    send(b'G', &[])?;
    let mut go = [0];
    if input.read_exact(&mut go).is_err() || go != [1] {
        return Ok(());
    }
    // EOF makes systemd reap the entire unit (KillMode=control-group).
    thread::spawn(move || {
        if input.read_exact(&mut go).is_ok() && go == *b"C" {
            let _ = send(b'C', &[]);
        }
        std::process::exit(125)
    });
    let Ok(mut child) = Command::new(&argv[0])
        .args(&argv[1..])
        .env_remove("NODE_OPTIONS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return failed();
    };
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let a = thread::spawn(move || pump(stdout, b'O'));
    let b = thread::spawn(move || pump(stderr, b'E'));
    if let Err(e) = child.stdin.take().unwrap().write_all(&source)
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(e.into());
    }
    let state = child.wait()?;
    for t in [a, b] {
        t.join().map_err(|_| anyhow::anyhow!("pipe"))??;
    }
    let reply = match state.code() {
        Some(n) => json!({"state":"exited","exit_code":n}),
        None => json!({"state":"signaled","signal":state.signal()}),
    };
    send(b'T', &serde_json::to_vec(&reply)?)?;
    Ok(())
}
pub fn run(args: &[String]) -> Result<()> {
    let [_, hash, mode] = args else {
        bail!("worker protocol")
    };
    ensure!(matches!(mode.as_str(), "sandbox" | "argv"));
    let mut digest = Sha256::new();
    let mut file = File::open("/proc/self/exe")?;
    let mut block = [0; 65536];
    loop {
        let n = file.read(&mut block)?;
        if n == 0 {
            break;
        }
        digest.update(&block[..n]);
    }
    ensure!(data_encoding::HEXLOWER.encode(&digest.finalize()) == *hash);
    verify(mode == "sandbox")?;
    serve()
}
