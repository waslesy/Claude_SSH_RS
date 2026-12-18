//! 配置：回环监听、代理身份、SSH 主机和逐文件授权。

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

const DEFAULT_LISTEN: &str = "127.0.0.1:8810";
const DEFAULT_ALIASES: [&str; 3] = ["alpha", "beta", "gamma"];

#[derive(Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub queue_runs: bool,
    /// Opt-in: mint a server-side logical session (`Mcp-Session-Id`) per client.
    /// Off by default because it also changes the response framing to SSE.
    #[serde(default)]
    pub stateful_sessions: bool,
    #[serde(default)]
    pub hosts: Vec<HostConfig>,
    pub auth: Option<crate::auth::AuthConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub alias: String,
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub diagnostic_services: Vec<String>,
    #[serde(default)]
    pub editable_files: Vec<String>,
    #[serde(default)]
    pub public_read_roots: Vec<String>,
    #[serde(default)]
    pub run_enabled: bool,
    pub green_scripts: Option<GreenScripts>,
}

/// Target-side sandbox root and exact log files. Files appear at /logs/<basename>.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GreenScripts {
    pub root: String,
    /// Expose read-only system procfs, still hiding other users' processes. Opt-in only.
    #[serde(default)]
    pub system_info: bool,
    /// A pre-staged /source and optional /vendor inside the dedicated root.
    pub project: Option<String>,
    #[serde(default)]
    pub logs: Vec<String>,
}

impl GreenScripts {
    fn validate(&self) -> anyhow::Result<()> {
        fn safe(path: &str) -> bool {
            path.starts_with('/')
                && path.len() <= 1024
                && path[1..].split('/').all(|c| {
                    !matches!(c, "" | "." | "..")
                        && c.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                })
        }
        anyhow::ensure!(
            safe(&self.root),
            "green_scripts.root 须为独立的目标机绝对路径"
        );
        if let Some(name) = &self.project {
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 32
                    && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
                "green_scripts.project 仅允许 1–32 位字母数字和连字符"
            );
        }
        let mut names = std::collections::HashSet::new();
        anyhow::ensure!(
            self.logs.len() <= 32
                && self
                    .logs
                    .iter()
                    .all(|p| safe(p) && names.insert(p.rsplit('/').next().unwrap())),
            "green_scripts.logs 须为 0–32 个绝对路径，且文件名不能重复"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReaderMode {
    #[default]
    #[serde(skip_deserializing)]
    Off,
    Auto,
    #[serde(untagged)]
    Bool(bool),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    #[serde(default)]
    pub persistent_reader: ReaderMode,
    pub file_helper: Option<FileHelper>,
    pub address: std::net::IpAddr,
    pub port: u16,
    pub user: String,
    pub identity_file: PathBuf,
    pub known_hosts_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileHelper {
    #[serde(default)]
    pub worker: bool,
    pub path: String,
    pub sha256: String,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_owned()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            queue_runs: false,
            stateful_sessions: false,
            auth: None,
            hosts: DEFAULT_ALIASES
                .iter()
                .map(|alias| HostConfig {
                    alias: (*alias).to_owned(),
                    ssh: None,
                    diagnostic_services: Vec::new(),
                    editable_files: Vec::new(),
                    public_read_roots: Vec::new(),
                    run_enabled: false,
                    green_scripts: None,
                })
                .collect(),
        }
    }
}

impl Config {
    /// 读 `CLAUDE_SSH_CONFIG` 指向的文件，缺省读当前目录的 `config.toml`。
    /// 文件不存在就用内置的三个测试别名；文件存在但解析失败时直接退出，
    /// 不悄悄退回默认值——那会让配置错误看起来像配置成功。
    pub fn load() -> anyhow::Result<Self> {
        let explicit = std::env::var_os("CLAUDE_SSH_CONFIG").map(PathBuf::from);
        let path = explicit
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new("config.toml"));
        let cfg: Self = match fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|e| anyhow::anyhow!("{} 解析失败: {e}", path.display()))?,
            Err(e) if explicit.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
                Self::default()
            }
            Err(e) => return Err(anyhow::anyhow!("{} 读取失败: {e}", path.display())),
        };
        cfg.listen_addr()?;
        let mut seen = std::collections::HashSet::new();
        for host in &cfg.hosts {
            if let Some(ssh) = &host.ssh {
                crate::ssh::validate(ssh)?;
            }
            if let Some(profile) = &host.green_scripts {
                profile.validate()?;
                if profile.project.is_some() {
                    anyhow::ensure!(
                        host.ssh
                            .as_ref()
                            .and_then(|ssh| ssh.file_helper.as_ref())
                            .is_some_and(|h| h.worker),
                        "开发副本需要原生 Worker"
                    );
                }
            }
            anyhow::ensure!(
                host.public_read_roots.len() <= 32
                    && host
                        .public_read_roots
                        .iter()
                        .all(|path| path.starts_with('/')
                            && path.len() <= 4096
                            && path[1..].split('/').all(|part| !part.is_empty()
                                && !part.starts_with('.')
                                && !part.chars().any(char::is_control))),
                "public_read_roots 必须为规范绝对目录，最多 32 项"
            );
            anyhow::ensure!(
                host.diagnostic_services
                    .iter()
                    .all(|unit| crate::service::valid(unit)),
                "diagnostic_services 需要精确的 .service 名称"
            );
            let alias = &host.alias;
            anyhow::ensure!(
                !alias.is_empty()
                    && alias.len() <= 64
                    && alias.as_bytes()[0].is_ascii_alphanumeric()
                    && alias
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "无效主机别名: {alias:?}"
            );
            anyhow::ensure!(
                seen.insert(alias.to_ascii_lowercase()),
                "重复主机别名: {alias}"
            );
        }
        Ok(cfg)
    }

    pub fn listen_addr(&self) -> anyhow::Result<std::net::SocketAddr> {
        let addr: std::net::SocketAddr = self
            .listen
            .parse()
            .map_err(|_| anyhow::anyhow!("listen 必须是字面 IP:端口: {}", self.listen))?;
        anyhow::ensure!(addr.ip().is_loopback(), "listen 只允许回环地址: {addr}");
        Ok(addr)
    }

    pub fn aliases(&self) -> Vec<String> {
        self.hosts.iter().map(|h| h.alias.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removed_transfer_lists_cannot_silently_change_policy() {
        for key in ["upload_files", "download_files"] {
            let config = format!("[[hosts]]\nalias='fixture'\n{key}=['/one']");
            assert!(toml::from_str::<Config>(&config).is_err());
        }
    }

    #[test]
    fn sandbox_logs_optional_but_still_validated() {
        let mut profile: GreenScripts = toml::from_str("root='/srv/sandbox'").unwrap();
        profile.validate().unwrap();
        profile.logs = vec!["/var/log/app".into(), "/tmp/app".into()];
        assert!(profile.validate().is_err());
        profile.logs = vec!["/var/log/../private".into()];
        assert!(profile.validate().is_err());
    }

    #[test]
    fn default_matches_the_three_test_aliases() {
        let config = Config::default();
        assert_eq!(config.listen, "127.0.0.1:8810");
        assert_eq!(
            config.aliases(),
            vec![
                "alpha".to_owned(),
                "beta".to_owned(),
                "gamma".to_owned()
            ]
        );
    }

    #[test]
    fn parses_explicit_listen_and_hosts() {
        let config: Config = toml::from_str(
            "listen = \"127.0.0.1:9000\"\n[[hosts]]\nalias = \"alpha\"\n[[hosts]]\nalias = \"beta\"\n",
        )
        .expect("valid toml");
        assert_eq!(config.listen, "127.0.0.1:9000");
        assert_eq!(
            config.aliases(),
            vec!["alpha".to_owned(), "beta".to_owned()]
        );
    }

    #[test]
    fn rejects_non_loopback_and_hostname() {
        for listen in ["0.0.0.0:8810", "[::]:8810", "localhost:8810"] {
            let config = Config {
                listen: listen.into(),
                ..Config::default()
            };
            assert!(config.listen_addr().is_err(), "{listen}");
        }
        let config = Config {
            listen: "[::1]:8810".into(),
            ..Config::default()
        };
        assert!(config.listen_addr().is_ok());
    }
}

#[cfg(test)]
mod reader_config_tests {
    use super::*;
    #[test]
    fn reader_modes() {
        let base = "address='127.0.0.1'\nport=22\nuser='test'\nidentity_file='key'\nknown_hosts_file='pins'\n";
        for (extra, want) in [
            ("", ReaderMode::Off),
            ("persistent_reader=false", ReaderMode::Bool(false)),
            ("persistent_reader=true", ReaderMode::Bool(true)),
            ("persistent_reader='auto'", ReaderMode::Auto),
        ] {
            assert_eq!(
                toml::from_str::<SshConfig>(&format!("{base}{extra}"))
                    .unwrap()
                    .persistent_reader,
                want
            );
        }
        assert!(toml::from_str::<SshConfig>(&format!("{base}persistent_reader='typo'")).is_err());
    }
}
