//! Server-side risk grading for one literal argument vector.
//!
//! The gateway never receives a shell string, so grading starts from an already
//! split argv and needs no shell parser. Anything the tables do not recognise is
//! `Yellow`: unseen work still costs one confirmation, never a silent pass.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Green,
    Yellow,
    Red,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Red => "red",
        }
    }
}

/// Programs whose entire argument space is inspection.
const READ_ONLY: &[&str] = &[
    "ls", "ll", "dir", "tree", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
    "wc", "which", "whereis", "locate", "df", "du", "free", "uptime", "uname", "whoami", "id",
    "pwd", "cal", "printenv", "lscpu", "lsblk", "lspci", "lsusb", "ps", "pgrep", "journalctl",
    "dmesg", "ping", "ss", "netstat", "dig", "nslookup", "traceroute", "mtr", "echo", "printf",
    "file", "stat", "md5sum", "sha256sum", "sha1sum", "seq", "sort", "uniq", "cut", "tr",
    "basename", "dirname", "realpath", "readlink", "nproc", "tty", "groups", "who", "w", "lsof",
    "iostat", "vmstat", "mpstat", "top", "free", "getcap", "timedatectl", "resolvectl",
];

/// Programs that destroy data, take the host down, or change its identity.
const DESTRUCTIVE: &[&str] = &[
    "rm", "rmdir", "dd", "fdisk", "parted", "shred", "wipefs", "cryptsetup", "lvremove",
    "vgremove", "pvremove", "truncate", "umount", "swapoff", "modprobe", "insmod", "rmmod",
    "kexec", "reboot", "shutdown", "poweroff", "halt", "init", "telinit", "passwd", "chpasswd",
    "visudo", "chattr", "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
    "gpasswd", "setcap", "setfacl", "at", "batch", "make", "gmake", "ninja", "xargs",
];

/// Wrappers that hand control to code the gateway cannot inspect.
const OPAQUE: &[&str] = &[
    "sudo", "su", "runuser", "pkexec", "doas", "chroot", "nsenter", "unshare", "eval", "exec",
    "source", ".", "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby",
    "php", "lua", "tclsh", "pwsh", "powershell", "node", "nodejs", "java", "dotnet",
];

/// Reversible writes that are ordinary words only when their target is ordinary.
const MUTATING: &[&str] = &[
    "cp", "mv", "mkdir", "touch", "tar", "unzip", "zip", "gzip", "gunzip", "install", "kill",
    "killall", "pkill", "chmod", "chown", "chgrp", "nano", "vi", "vim", "tee", "wget", "awk",
    "gawk", "mawk", "nawk", "env", "ln", "patch", "rsync", "scp", "tcpdump",
];

/// Environment variables that turn any program into a loader for foreign code.
fn loads_code(arg: &str) -> bool {
    [
        "LD_PRELOAD=",
        "LD_LIBRARY_PATH=",
        "DYLD_INSERT_LIBRARIES=",
        "DYLD_LIBRARY_PATH=",
        "BASH_ENV=",
        "ENV=",
        "PYTHONPATH=",
        "PYTHONSTARTUP=",
        "NODE_OPTIONS=",
        "PERL5OPT=",
        "RUBYOPT=",
    ]
    .iter()
    .any(|prefix| arg.starts_with(prefix))
}

/// Only the system search path counts as a reviewable program.
fn system_binary(program: &str) -> bool {
    ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"]
        .iter()
        .any(|prefix| program.strip_prefix(prefix).is_some_and(|name| !name.contains('/')))
}

fn verb<'a>(args: &'a [String], valued: &[&str]) -> Option<&'a str> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if !arg.starts_with('-') {
            return Some(arg);
        }
        index += if valued.contains(&arg.as_str()) { 2 } else { 1 };
    }
    None
}

fn systemctl(args: &[String]) -> Level {
    match verb(args, &["--type", "-t", "--state", "--property", "-p", "--host", "-H"]) {
        Some("status" | "is-active" | "is-enabled" | "is-failed" | "list-units" | "list-timers"
        | "list-unit-files" | "show" | "cat" | "get-default") => Level::Green,
        Some("start" | "stop" | "restart" | "reload" | "try-restart" | "reload-or-restart"
        | "reset-failed") => Level::Yellow,
        _ => Level::Red,
    }
}

fn git(args: &[String]) -> Level {
    let joined = format!(" {}", args.join(" "));
    let forced_push = joined.contains(" push") && (joined.contains("--force") || joined.contains(" -f"));
    if joined.contains(" clean") || joined.contains("reset --hard") || forced_push {
        return Level::Red;
    }
    let Some(name) = verb(args, &["-C", "-c", "--git-dir", "--work-tree", "--namespace"]) else {
        return Level::Yellow;
    };
    match name {
        "status" | "log" | "diff" | "show" | "branch" | "tag" | "remote" | "fetch" | "blame"
        | "describe" | "rev-parse" | "ls-files" | "shortlog" | "grep" => Level::Green,
        _ => Level::Yellow,
    }
}

fn container(args: &[String]) -> Level {
    let Some(name) = verb(
        args,
        &["--context", "-c", "--host", "-H", "--config", "-l", "--log-level"],
    ) else {
        return Level::Yellow;
    };
    match name {
        "ps" | "images" | "logs" | "inspect" | "stats" | "info" | "version" | "port" | "top"
        | "diff" => Level::Green,
        "start" | "stop" | "restart" | "build" | "pull" | "push" | "exec" | "compose" => {
            Level::Yellow
        }
        _ => Level::Red,
    }
}

fn kubectl(args: &[String]) -> Level {
    let Some(name) = verb(args, &["-n", "--namespace", "--context", "--kubeconfig", "-s"]) else {
        return Level::Yellow;
    };
    match name {
        "get" | "describe" | "logs" | "top" | "explain" | "api-resources" | "api-versions"
        | "version" | "config" => Level::Green,
        _ => Level::Red,
    }
}

fn package_manager(args: &[String]) -> Level {
    let Some(name) = verb(args, &[]) else {
        return Level::Yellow;
    };
    match name {
        "list" | "show" | "search" | "policy" | "info" | "check-update" | "repolist"
        | "depends" | "rdepends" | "stats" => Level::Green,
        "install" | "update" | "upgrade" | "add" | "reinstall" => Level::Yellow,
        _ => Level::Red,
    }
}

fn curl(args: &[String]) -> Level {
    let writes = args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "-d" | "--data" | "--data-binary" | "--data-raw" | "-F" | "--form" | "-T"
                | "--upload-file" | "-o" | "--output" | "-O" | "--remote-name" | "-X" | "--request"
        )
    });
    if writes {
        return Level::Yellow;
    }
    Level::Green
}

fn network(args: &[String]) -> Level {
    let changes = args.iter().any(|arg| {
        matches!(arg.as_str(), "set" | "del" | "delete" | "flush" | "replace" | "add" | "down" | "up")
    });
    if changes {
        return Level::Red;
    }
    if args.is_empty() {
        return Level::Green;
    }
    Level::Yellow
}

/// Names that never read as ordinary: secrets first, convenience second.
pub fn sensitive(path: &str) -> bool {
    const MARKERS: &[&str] = &[
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "/.docker/config.json",
        "/.netrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "authorized_keys",
        "known_hosts",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ssh/",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".env",
        "credentials",
        "secrets",
    ];
    MARKERS.iter().any(|marker| path.contains(marker))
}

/// Writing here can take the host out of service or rewrite how it boots.
const PROTECTED_ROOTS: &[&str] = &[
    "/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/lib/", "/lib64/", "/root/", "/sys/",
    "/proc/", "/dev/", "/var/lib/", "/var/spool/", "/var/log/",
];

/// Neither a plain write nor a plain edit: the target decides, not the verb.
pub fn protected(path: &str) -> bool {
    sensitive(path) || PROTECTED_ROOTS.iter().any(|root| path.starts_with(root))
}

/// Where a mutating command actually writes. Sources are ignored on purpose:
/// `cp /etc/hosts /tmp/x` reads a protected file but only writes to /tmp.
fn write_targets<'a>(base: &str, args: &'a [String]) -> Vec<&'a str> {
    let operands: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    let flag_value = |flags: &[&str]| -> Vec<&'a str> {
        args.windows(2)
            .filter(|pair| flags.contains(&pair[0].as_str()))
            .map(|pair| pair[1].as_str())
            .collect()
    };
    match base {
        "cp" | "mv" | "install" | "ln" | "rsync" | "patch" => {
            operands.last().copied().into_iter().collect()
        }
        // Only the in-place form writes; a plain sed is a filter over its input.
        "sed" if in_place(args) => operands.last().copied().into_iter().collect(),
        "sed" => Vec::new(),
        "tee" => operands,
        "curl" => flag_value(&["-o", "--output"]),
        "wget" => flag_value(&["-O", "--output-document"]),
        _ => Vec::new(),
    }
}

fn escapes_protected_target(base: &str, args: &[String]) -> bool {
    write_targets(base, args)
        .into_iter()
        .any(|target| target.starts_with('/') && protected(target))
}

/// `sed -i` is the only in-place form; without it sed is just a filter.
fn in_place(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg == "-i" || (arg.starts_with("-i") && !arg.starts_with("--")))
}

fn executes_command(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg == "e" || arg.ends_with(";e") || arg.ends_with("/e"))
}

pub fn grade(program: &str, args: &[String]) -> Level {
    let base = program.rsplit('/').next().unwrap_or(program).to_ascii_lowercase();
    let base = base.as_str();
    if program.starts_with('/') && !system_binary(program) {
        return Level::Red;
    }
    if args.iter().any(|arg| loads_code(arg)) {
        return Level::Red;
    }
    if OPAQUE.contains(&base) {
        return Level::Red;
    }
    // The destination decides for a write: `cp a /etc/x` is not the same grade as `cp a /tmp/x`.
    if escapes_protected_target(base, args) {
        return Level::Red;
    }
    match base {
        "find" if args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-delete" | "-exec" | "-execdir" | "-ok" | "-okdir")) =>
        {
            Level::Red
        }
        "find" => Level::Green,
        "awk" | "gawk" | "mawk" | "nawk"
            if args.iter().any(|arg| arg.contains("system(") || arg.contains("getline")) =>
        {
            Level::Red
        }
        "env" if args.iter().any(|arg| !arg.starts_with('-') && !arg.contains('=')) => Level::Red,
        "sed" if executes_command(args) => Level::Red,
        "sed" if in_place(args) => Level::Yellow,
        "sed" => Level::Green,
        "sort" if args.iter().any(|arg| arg == "-o" || arg.starts_with("--output")) => Level::Yellow,
        "date" if args.iter().any(|arg| arg == "-s" || arg.starts_with("--set")) => Level::Red,
        "hostname" if !args.is_empty() => Level::Red,
        "hostnamectl" if args.first().is_some_and(|arg| arg.starts_with("set-")) => Level::Yellow,
        "hostnamectl" => Level::Green,
        "crontab" if args.len() == 1 && args[0] == "-l" => Level::Green,
        "crontab" => Level::Red,
        "mount" if args.is_empty() => Level::Green,
        "mount" => Level::Red,
        "systemctl" => systemctl(args),
        "git" => git(args),
        "docker" | "podman" => container(args),
        "kubectl" => kubectl(args),
        "helm" => match verb(args, &[]) {
            Some("list" | "status" | "get" | "history" | "show" | "template") => Level::Green,
            Some("install" | "upgrade" | "uninstall" | "rollback") => Level::Red,
            _ => Level::Yellow,
        },
        "terraform" => match verb(args, &[]) {
            Some("plan" | "show" | "output" | "validate" | "fmt" | "providers" | "version") => {
                Level::Green
            }
            _ => Level::Red,
        },
        "apt" | "apt-get" | "yum" | "dnf" | "pacman" | "pip" | "pip3" | "gem" | "cargo" | "go" => {
            package_manager(args)
        }
        "curl" => curl(args),
        "ip" | "ifconfig" | "route" => network(args),
        "dpkg" if args.first().is_some_and(|arg| arg == "-i" || arg == "--install") => Level::Red,
        "mysql" | "mariadb" | "psql" | "sqlite3"
            if args.iter().any(|arg| arg == "-e" || arg == "-c" || arg.starts_with("--execute")) =>
        {
            Level::Red
        }
        "screen" | "tmux" if args.iter().any(|arg| arg == "-ls" || arg == "ls" || arg == "list-sessions") => {
            Level::Green
        }
        _ if DESTRUCTIVE.contains(&base) => Level::Red,
        _ if MUTATING.contains(&base) => Level::Yellow,
        _ if READ_ONLY.contains(&base) => Level::Green,
        _ => Level::Yellow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(program: &str, args: &[&str]) -> Level {
        grade(program, &args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn inspection_is_green() {
        for (program, args) in [
            ("ls", vec!["-la", "/var/log"]),
            ("/usr/bin/cat", vec!["/etc/os-release"]),
            ("ps", vec!["-e"]),
            ("free", vec!["-h"]),
            ("df", vec!["-h", "/"]),
            ("journalctl", vec!["-u", "nginx", "-n", "50"]),
            ("cat", vec!["/var/log/nginx/error.log"]),
        ] {
            assert_eq!(level(program, &args), Level::Green, "{program} {args:?}");
        }
    }

    #[test]
    fn reversible_writes_need_one_confirmation() {
        for (program, args) in [
            ("cp", vec!["/tmp/a", "/tmp/b"]),
            ("mkdir", vec!["/tmp/new"]),
            ("sed", vec!["-i", "s/a/b/", "/tmp/f"]),
            ("systemctl", vec!["restart", "nginx"]),
            ("git", vec!["push", "origin", "main"]),
        ] {
            assert_eq!(level(program, &args), Level::Yellow, "{program} {args:?}");
        }
    }

    #[test]
    fn destructive_and_opaque_work_requires_totp() {
        for (program, args) in [
            ("rm", vec!["-rf", "/srv/data"]),
            ("dd", vec!["if=/dev/zero", "of=/dev/sda"]),
            ("systemctl", vec!["poweroff"]),
            ("bash", vec!["-c", "echo hi"]),
            ("python3", vec!["-c", "print(1)"]),
            ("find", vec!["/tmp", "-delete"]),
            ("awk", vec!["BEGIN { system(\"id\") }"]),
            ("/tmp/payload", vec![]),
            ("git", vec!["clean", "-fdx"]),
            ("docker", vec!["rm", "api"]),
            ("crontab", vec!["jobs.txt"]),
        ] {
            assert_eq!(level(program, &args), Level::Red, "{program} {args:?}");
        }
    }

    #[test]
    fn unknown_programs_stay_yellow() {
        assert_eq!(level("frobnicate", &["--payload", "x"]), Level::Yellow);
    }

    #[test]
    fn a_write_is_graded_by_its_destination() {
        for (program, args) in [
            ("cp", vec!["/tmp/a", "/etc/passwd"]),
            ("mv", vec!["/tmp/a", "/usr/local/bin/x"]),
            ("install", vec!["-m", "755", "/tmp/a", "/etc/cron.d/x"]),
            ("tee", vec!["/etc/nginx/conf.d/x.conf"]),
            ("sed", vec!["-i", "s/a/b/", "/etc/ssh/sshd_config"]),
            ("curl", vec!["-o", "/etc/profile.d/x.sh", "https://x.invalid"]),
            ("wget", vec!["-O", "/var/spool/cron/root", "https://x.invalid"]),
        ] {
            assert_eq!(level(program, &args), Level::Red, "{program} {args:?}");
        }
        for (program, args) in [
            ("cp", vec!["/tmp/a", "/tmp/b"]),
            ("cp", vec!["/etc/hosts", "/tmp/copy"]),
            ("mv", vec!["/tmp/a", "/srv/app/b"]),
            ("tee", vec!["/tmp/out"]),
            ("sed", vec!["-i", "s/a/b/", "/tmp/f"]),
        ] {
            assert_eq!(level(program, &args), Level::Yellow, "{program} {args:?}");
        }
    }

    #[test]
    fn a_filter_that_only_reads_stays_green() {
        assert_eq!(level("sed", &["-n", "1,5p", "/etc/hosts"]), Level::Green);
        assert_eq!(level("find", &["/etc", "-name", "*.conf"]), Level::Green);
        assert_eq!(level("curl", &["https://example.invalid"]), Level::Green);
        assert_eq!(level("sed", &["e", "id", "/tmp/f"]), Level::Red);
    }

    #[test]
    fn read_and_edit_gating_share_one_definition() {
        assert!(protected("/etc/nginx/nginx.conf"));
        assert!(protected("/var/log/app/x.log"));
        assert!(protected("/srv/app/.env"));
        assert!(!protected("/srv/app/config.yml"));
        assert!(!protected("/tmp/f"));
        // A config file is readable but not writable without a window.
        assert!(sensitive("/srv/app/.env") && !sensitive("/etc/nginx/nginx.conf"));
    }
}
