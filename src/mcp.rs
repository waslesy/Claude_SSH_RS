//! MCP 工具层：主机查询、受控执行、审批、读取、搜索、编辑与传输。

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{Json, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Clone)]
pub(crate) struct ReadBudget {
    pub deadline: tokio::time::Instant,
    pub cancelled: tokio_util::sync::CancellationToken,
}

#[derive(Clone)]
pub struct ClaudeSsh {
    tool_router: ToolRouter<Self>,
    stdio: bool,
    config: Arc<Config>,
    read_slots: Arc<tokio::sync::Semaphore>,
    pool: Arc<crate::pool::Pool>,
    auth: Option<Arc<crate::auth::Auth>>,
    run_slots: Arc<crate::run::Admission>,
    cache: Arc<crate::output::Cache>,
    hud: Arc<crate::hud::Hud>,
    transfers: Option<Arc<crate::transfer::Transfers>>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum TotpAction {
    Verify,
    Status,
    Close,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TotpRequest {
    code: Option<String>,
    action: TotpAction,
    host: Option<String>,
    summary: Option<String>,
    #[schemars(skip)]
    window_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    host: Option<String>,
    path: Option<String>,
    output_id: Option<String>,
    stream: Option<String>,
    #[serde(default)]
    offset: u64,
    limit: Option<usize>,
}

#[derive(Serialize, JsonSchema)]
struct ReadResponse {
    text: String,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum SearchMode {
    Name,
    Content,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchRequest {
    host: String,
    directory: String,
    mode: SearchMode,
    query: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditRequest {
    pub host: String,
    pub path: String,
    pub sha256: String,
    #[schemars(skip)]
    pub window_id: Option<String>,
    pub old: String,
    pub new: String,
}
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct HostsRequest {
    #[serde(default)]
    #[schemars(description = "主机别名；省略时列出全部已配置别名")]
    pub host: Option<String>,
    #[serde(default)]
    #[schemars(description = "显式采样系统和资源；须指定 host 且已有连接，不额外建连")]
    pub sample: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct HostStatus {
    pub alias: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct HostsResponse {
    pub hosts: Vec<HostStatus>,
}

/// 纯函数：不碰连接、不读时间，便于直接断言。
fn resolve_hosts(aliases: &[String], request: &HostsRequest) -> Result<HostsResponse, String> {
    if request.sample && request.host.is_none() {
        return Err("采样须指定主机".into());
    }

    let hosts = match &request.host {
        Some(alias) => {
            if !aliases.iter().any(|known| known == alias) {
                return Err(format!(
                    "未知主机别名 {alias}；可用别名：{}",
                    aliases.join("、")
                ));
            }
            vec![HostStatus {
                alias: alias.clone(),
                state: "unknown".to_owned(),
                system: None,
                usage: None,
            }]
        }
        None => aliases
            .iter()
            .map(|alias| HostStatus {
                alias: alias.clone(),
                state: "unknown".to_owned(),
                system: None,
                usage: None,
            })
            .collect(),
    };

    Ok(HostsResponse { hosts })
}

fn public_tree(host: &crate::config::HostConfig, path: &str) -> bool {
    host.public_read_roots.iter().any(|root| path == root || path.strip_prefix(root).is_some_and(|tail| tail.starts_with('/')))
}

impl ClaudeSsh {
    fn red_grant(&self, host: &str) -> Result<(&crate::auth::Auth, String), String> {
        let auth = self.auth.as_deref().ok_or("red_window_required")?;
        let id = auth.active_window_id(host).ok_or("red_window_required")?;
        Ok((auth, id))
    }
}

#[tool_router(router = tool_router)]
impl ClaudeSsh {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<Config>,
        read_slots: Arc<tokio::sync::Semaphore>,
        pool: Arc<crate::pool::Pool>,
        auth: Option<Arc<crate::auth::Auth>>,
        run_slots: Arc<crate::run::Admission>,
        cache: Arc<crate::output::Cache>,
        hud: Arc<crate::hud::Hud>,
        transfers: Option<Arc<crate::transfer::Transfers>>,
        stdio: bool,
    ) -> Self {
        let mut tool_router = Self::tool_router();
        if stdio {
            tool_router.remove_route("transfer");
            tool_router.remove_route("totp");
        } else {
            tool_router.remove_route("download");
        }
        Self {
            tool_router,
            stdio,
            config,
            read_slots,
            pool,
            auth,
            run_slots,
            cache,
            hud,
            transfers,
        }
    }

    #[tool(
        description = "在目标主机执行命令。传 argv，或传 language + source：shell 用 /bin/sh，python 用 Python 3，js 用 Node.js。Bash 专属语法用 red 的 argv 调 /bin/bash -c。green 支持固定只读命令和已配置的只读沙箱（日志在 /logs）。yellow 同样受限，用户确认后传 confirm_yellow=true 开 60 秒窗，已有同主机红窗可直接用且不续期。其他宿主机命令需红窗。结果 unknown 时先核实远端状态。"
    )]
    async fn run(
        &self,
        Parameters(mut q): Parameters<crate::run::RunRequest>,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<serde_json::Value>, String> {
        let host = self
            .config
            .hosts
            .iter()
            .find(|h| h.alias == q.host)
            .ok_or("未知主机别名")?;
        let (Some(auth), Some(cfg), true) = (&self.auth, &host.ssh, host.run_enabled) else {
            return Ok(Json(crate::run::not_started(&q.host, "run_disabled")));
        };
        if q.window_id.is_none() {
            q.window_id = auth.active_window_id(&q.host);
        }
        let window_id = q.window_id.clone();
        let mut result = crate::run::execute(
            auth,
            &self.pool,
            &self.run_slots,
            &cancelled,
            (cfg, host.green_scripts.as_ref()),
            q,
            &self.cache,
        )
        .await?;
        if result["risk"] == "yellow" {
            result["yellow_window"] = auth.yellow_status(result["host"].as_str().unwrap_or_default());
        }
        if let Some(id) = window_id {
            result["red_window"] = auth.status(&id);
        }
        Ok(Json(result))
    }

    #[tool(
        description = "仅本地 STDIO。用 host、remotePath、localPath 和用户提供的 TOTP code，将白名单远端文件存到 MCP 进程所在机器；目标文件须尚不存在。云端部署给用户设备下载时用 transfer。"
    )]
    async fn download(
        &self,
        Parameters(q): Parameters<crate::transfer::LocalDownload>,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<serde_json::Value>, String> {
        if !self.stdio {
            return Err("仅 stdio 支持本机下载".into());
        }
        let transfers = self.transfers.as_ref().ok_or("未配置传输授权")?;
        tokio::select! { biased;
            _ = cancelled.cancelled() => Err("下载已取消".into()),
            result = transfers.save_local(q) => result.map(Json),
        }
    }

    #[tool(
        description = "HTTP 文件传输。传 host、远端白名单 path 和 direction。upload 让用户选设备上的文件上传；download 让用户把远端文件下载到设备。把返回的链接和临时密码交给用户，用户在网页输入密码和当前 TOTP 兑换。签发链接后传输尚待用户完成。"
    )]
    async fn transfer(
        &self,
        Parameters(q): Parameters<crate::transfer::Request>,
    ) -> Result<Json<serde_json::Value>, String> {
        self.transfers
            .as_ref()
            .ok_or("未配置传输授权")?
            .issue(q)
            .map(Json)
    }

    #[tool(
        description = "红操作前先按 host 查 status。active 且 remaining_seconds 足够启动就直接执行；无窗、过期或来不及启动时，说明动作与回退，再用 verify 传 host、summary、用户提供的 6 位 code。红操作实际启动时续期 300 秒，自开窗起最多 1800 秒。status 同时返回黄窗状态；close 按 host 关闭红黄窗。"
    )]
    async fn totp(
        &self,
        Parameters(q): Parameters<TotpRequest>,
    ) -> Result<Json<serde_json::Value>, String> {
        let auth = self.auth.as_ref().ok_or("未配置红窗")?;
        match (q.action, q.host, q.summary, q.window_id, q.code.as_deref()) {
            (TotpAction::Verify, Some(host), Some(summary), None, Some(code)) => {
                if !self
                    .config
                    .hosts
                    .iter()
                    .any(|h| h.alias == host && h.ssh.is_some())
                {
                    return Err("该别名不存在或未配置 SSH".into());
                }
                auth.open_window(host, summary, code).map(Json).map_err(str::to_owned)
            }
            (TotpAction::Status, Some(host), None, None, None) => {
                let id = auth.active_window_id(&host);
                let mut status = auth.status(id.as_deref().unwrap_or_default());
                status["yellow_window"] = auth.yellow_status(&host);
                Ok(Json(status))
            }
            (TotpAction::Status, None, None, Some(id), None) => Ok(Json(auth.status(&id))),
            (TotpAction::Close, Some(host), None, None, None) => {
                auth.close_host(&host);
                Ok(Json(auth.status("")))
            }
            (TotpAction::Close, None, None, Some(id), None) => {
                auth.close(&id);
                Ok(Json(auth.status(&id)))
            }
            _ => Err("verify 需要 host、summary 和 code；status/close 只需要 host".into()),
        }
    }

    #[tool(
        description = "按 host 编辑 editable_files 中允许的文件。sha256 为当前文件摘要，old 须唯一。先查该主机 totp status，窗口够启动就直接编辑，网关自动用窗。"
    )]
    async fn edit_file(
        &self,
        Parameters(q): Parameters<EditRequest>,
    ) -> Result<Json<serde_json::Value>, String> {
        let host = self
            .config
            .hosts
            .iter()
            .find(|h| h.alias == q.host)
            .ok_or("未知主机别名")?;
        if !host.editable_files.contains(&q.path) {
            return Err("此路径未配置为可编辑；未执行".into());
        }
        let cfg = host.ssh.as_ref().ok_or("未配置 SSH")?;
        let _permit = self.read_slots.try_acquire().map_err(|_| "繁忙，未执行")?;
        let auth = self.auth.as_ref().ok_or("red_window_required")?;
        let window_id = q.window_id.clone().or_else(|| auth.active_window_id(&q.host));
        let id = window_id.as_deref().unwrap_or_default();
        if !auth.is_active(id, &q.host) {
            return Err("red_window_required".into());
        }
        let mut result = crate::ssh::edit(&self.pool, &q.host, cfg, &q, auth, id).await?;
        result["red_window"] = auth.status(id);
        Ok(Json(result))
    }
    #[tool(
        description = "公开目录可直接搜，其余须有同主机红窗。在指定目录按文件名通配符或正文固定字符串搜索；partial=true 表示有跳过或达到预算。"
    )]
    async fn search(
        &self,
        Parameters(q): Parameters<SearchRequest>,
    ) -> Result<Json<serde_json::Value>, String> {
        let host = self.config.hosts.iter().find(|h| h.alias == q.host).ok_or("未知主机别名")?;
        let cfg = host.ssh.as_ref().ok_or("此主机未配置 SSH")?;
        let _permit = self
            .read_slots
            .try_acquire()
            .map_err(|_| "SSH 读取繁忙，未发出请求")?;
        let red = if public_tree(host, &q.directory) { self.red_grant(&q.host).ok() } else { Some(self.red_grant(&q.host)?) };
        let result = crate::ssh::search(
            &self.pool,
            &q.host,
            cfg,
            &q.directory,
            match q.mode {
                SearchMode::Name => "name",
                SearchMode::Content => "content",
            },
            &q.query,
            red.is_none(),
        )
        .await?;
        if red.as_ref().is_some_and(|(auth, id)| !auth.is_active(id, &q.host)) {
            return Err("red_window_required".into());
        }
        Ok(Json(result))
    }
    #[tool(
        description = "读取远端 UTF-8 文件（host/path）或续读 run 留存输出（output_id，可选 stream=stdout/stderr）；最多 12 KiB 原始字节。系统版本与配置的公开目录可直接读，其他文件和红色命令的留存输出须有同主机红窗。"
    )]
    async fn read(
        &self,
        Parameters(q): Parameters<ReadRequest>,
        extensions: rmcp::model::Extensions,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<serde_json::Value>, String> {
        let limit = q.limit.unwrap_or(12288);
        let (host, path) = match (&q.host, &q.path, &q.output_id, &q.stream) {
            (None, None, Some(id), stream) => {
                return self
                    .cache
                    .read(id, stream.as_deref(), q.offset, limit, |host| {
                        let (auth, id) = self.red_grant(host)?;
                        if auth.is_active(&id, host) { Ok(()) } else { Err("red_window_required".into()) }
                    })
                    .map(Json);
            }
            (Some(host), Some(path), None, None) => (host, path),
            _ => return Err("host/path 与 output_id 二选一".into()),
        };
        let h = self
            .config
            .hosts
            .iter()
            .find(|h| h.alias == *host)
            .ok_or("未知主机别名")?;
        let cfg = h.ssh.as_ref().ok_or("此主机未配置 SSH")?;
        let green_path = matches!(path.as_str(), "/etc/os-release" | "/usr/lib/os-release");
        let path = if green_path { "/usr/lib/os-release" } else { path.as_str() };
        let red = if green_path || public_tree(h, path) { self.red_grant(host).ok() } else { Some(self.red_grant(host)?) };
        let fallback = ReadBudget {
            deadline: tokio::time::Instant::now() + crate::ssh::IO_BUDGET,
            cancelled,
        };
        let budget = extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<ReadBudget>())
            .unwrap_or(&fallback);
        let (text, truncated) = tokio::select! {
            biased;
            _ = budget.cancelled.cancelled() => return Err("SSH 读取已取消".into()),
            _ = tokio::time::sleep_until(budget.deadline) => return Err("SSH 读取超时 (10s)".into()),
            result = async {
                let _permit = self.read_slots.acquire().await.map_err(|_| "读取队列已关闭")?;
                if tokio::time::Instant::now() >= budget.deadline { return Err("SSH 读取超时 (10s)".into()); }
                if red.as_ref().is_some_and(|(auth, id)| !auth.is_active(id, host)) {
                    return Err("red_window_required".into());
                }
                crate::ssh::read(&self.pool, host, cfg, path, q.offset, limit, budget.deadline, red.is_none()).await
            } => result?,
        };
        if red.as_ref().is_some_and(|(auth, id)| !auth.is_active(id, host)) {
            return Err("red_window_required".into());
        }
        if truncated && text.is_empty() {
            return Err("limit 太小，无法容纳一个 UTF-8 字符".into());
        }
        let next_offset = truncated.then_some(q.offset + text.len() as u64);
        use sha2::{Digest, Sha256};
        let sha256 = (q.offset == 0 && !truncated)
            .then(|| data_encoding::HEXLOWER.encode(&Sha256::digest(text.as_bytes())));
        Ok(Json(
            serde_json::to_value(ReadResponse {
                sha256,
                text,
                truncated,
                next_offset,
            })
            .expect("serializable read response"),
        ))
    }

    #[tool(
        name = "hosts",
        description = "列出已配置的主机别名与已知连接状态。默认不登录任何目标机，不建立 SSH 连接。"
    )]
    async fn hosts(
        &self,
        Parameters(request): Parameters<HostsRequest>,
    ) -> Result<Json<HostsResponse>, String> {
        let mut result = resolve_hosts(&self.config.aliases(), &request)?;
        for status in &mut result.hosts {
            let existing = self.pool.existing(&status.alias).await;
            if existing.is_some() {
                status.state = "connected".into();
            }
            if request.sample {
                let socket = existing.ok_or("没有可复用连接；HUD 不主动建立 SSH")?;
                let cfg = self
                    .config
                    .hosts
                    .iter()
                    .find(|h| h.alias == status.alias)
                    .and_then(|h| h.ssh.as_ref())
                    .ok_or("未配置 SSH")?;
                self.hud.sample(&status.alias, socket, cfg).await?;
            }
            if let Some((system, usage)) = self.hud.recent(&status.alias) {
                status.system = Some(system);
                status.usage = Some(usage);
            }
        }
        Ok(Json(result))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ClaudeSsh {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("claude-ssh", env!("CARGO_PKG_VERSION")))
            .with_instructions("Claude-SSH：绿操作直接执行；黄色仅限受约束操作，先查同主机窗口，无窗时说明影响并征得用户确认，再传 confirm_yellow=true。红操作先按 host 查 totp status，窗口不足时请用户给码并 verify。")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aliases() -> Vec<String> {
        vec![
            "alpha".to_owned(),
            "beta".to_owned(),
            "gamma".to_owned(),
        ]
    }

    #[test]
    fn lists_every_configured_alias() {
        let response = resolve_hosts(&aliases(), &HostsRequest::default()).expect("no error");
        let names: Vec<_> = response.hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(names, ["alpha", "beta", "gamma"]);
        assert!(response.hosts.iter().all(|h| h.state == "unknown"));
    }

    #[test]
    fn filters_to_requested_alias() {
        let request = HostsRequest {
            host: Some("beta".to_owned()),
            sample: false,
        };
        let response = resolve_hosts(&aliases(), &request).expect("no error");
        assert_eq!(response.hosts.len(), 1);
        assert_eq!(response.hosts[0].alias, "beta");
    }

    #[test]
    fn rejects_unknown_alias_instead_of_substituting() {
        let request = HostsRequest {
            host: Some("rainyum".to_owned()),
            sample: false,
        };
        let error = resolve_hosts(&aliases(), &request).expect_err("unknown alias must fail");
        assert!(error.contains("rainyum"), "{error}");
        assert!(error.contains("alpha"), "{error}");
    }

    #[test]
    fn refuses_sample_without_ssh() {
        let request = HostsRequest {
            host: None,
            sample: true,
        };
        let error = resolve_hosts(&aliases(), &request).expect_err("sample must fail");
        assert!(error.contains("须指定主机"), "{error}");
    }
}
