//! 路径敏感度判断。沙箱是命令执行的唯一边界；命令分级已删除。
//! `mcp.rs` 用这些规则为文件读取和编辑检查红窗。

/// Only these exact, non-process paths may be read without a grant. Never an edit exemption.
pub const PROC_METADATA: [&str; 5] = [
    "/proc/cpuinfo",
    "/proc/version",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/loadavg",
];

/// 标记已知的凭据路径和可能暴露进程信息的路径。
pub fn sensitive(path: &str) -> bool {
    const MARKERS: &[&str] = &[
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "/.docker/config.json",
        "/.kube/config",
        "/.config/gcloud/",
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
    ];
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    std::path::Path::new(path).starts_with("/proc")
        || MARKERS.iter().any(|m| path.contains(m))
        || name.ends_with(".jks")
        || path.split('/').any(|part| matches!(part, "credentials" | "secrets"))
        || name.split_once('.').is_some_and(|(stem, suffix)| {
            matches!(stem, "credentials" | "secrets")
                && matches!(
                    suffix.rsplit('.').next().unwrap_or_default(),
                    "json" | "toml" | "yaml" | "yml" | "ini" | "conf" | "cfg" | "txt" | "xml" | "properties"
                )
        })
}

const PROTECTED_ROOTS: &[&str] = &[
    "/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/lib/", "/lib64/", "/root/", "/sys/",
    "/proc/", "/dev/", "/var/lib/", "/var/spool/", "/var/log/",
];

/// 写入此路径可能损坏系统或改变启动方式。
pub fn protected(path: &str) -> bool {
    sensitive(path) || PROTECTED_ROOTS.iter().any(|root| path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_edit_gating_share_one_definition() {
        for path in PROC_METADATA {
            assert!(protected(path), "metadata reads must not exempt edits: {path}");
        }
        assert!(protected("/etc/nginx/nginx.conf"));
        assert!(protected("/var/log/app/x.log"));
        assert!(protected("/srv/app/.env"));
        assert!(!protected("/srv/app/config.yml"));
        assert!(!protected("/tmp/f"));
        assert!(sensitive("/srv/app/.env") && !sensitive("/etc/nginx/nginx.conf"));
    }
}
