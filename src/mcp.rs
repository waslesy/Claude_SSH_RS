//! MCP 工具层：对外只有 `hosts`、`run`、`transfer`、`totp` 四个工具。
//!
//! `run` 用 `action` 收编了读取、精确编辑与执行；`transfer` 用 `local_path`
//! 收编了本机保存；`totp` 只剩 setup/verify。风险等级全部由服务端按内容判定。
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{Json, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{Config, HostConfig};

#[derive(Clone)]
pub(crate) struct ReadBudget {
    pub deadline: tokio::time::Instant,
    pub cancelled: tokio_util::sync::CancellationToken,
}

/// Logical MCP session bound to this request. Empty means the transport could not
/// name one, so authorization is refused instead of shared.
#[derive(Clone, Default)]
pub struct SessionKey(pub String);

#[derive(Clone)]
pub struct ClaudeSsh {
    tool_router: ToolRouter<Self>,
    jobs: crate::jobs::Jobs,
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

#[derive(Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Action {
    #[default]
    Exec,
    Read,
    Edit,
    Diagnose,
    Start,
    Status,
    Cancel,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunCall {
    host: String,
    #[serde(default)]
    #[schemars(description = "exec（默认）执行命令；read 读文件或续读输出；edit 精确替换。")]
    action: Action,
    #[schemars(
        description = "start/status/cancel 必需：先选唯一任务 ID，1–64 位字母数字或 ._-。同会话同主机查询，终态保留 10 分钟，网关重启失效。"
    )]
    job_id: Option<String>,
    #[schemars(description = "diagnose：仅限 diagnostic_services 已授权的完整 .service 名称。")]
    service: Option<String>,
    #[schemars(description = "exec：字面量参数向量，程序名放第一个元素。")]
    argv: Option<Vec<String>>,
    #[schemars(
        description = "exec：与 source 成对。隔离根不是宿主文件系统；仅见运行时自带的 /etc、获准的 /logs 等。system_info=true 时有实时只读 /proc 系统信息，否则仅进程子集。"
    )]
    language: Option<crate::run::Language>,
    source: Option<String>,
    cwd: Option<String>,
    #[schemars(description = "exec：毫秒，默认 30000，范围 3000–300000。")]
    timeout_ms: Option<u64>,
    #[schemars(description = "read：远端绝对路径。")]
    path: Option<String>,
    #[schemars(description = "read：起始字节偏移，默认 0。")]
    offset: Option<u64>,
    #[schemars(description = "read：最多返回的原始字节，默认 12288。")]
    limit: Option<usize>,
    #[schemars(description = "read：只给 output_id 时续读该次 run 留存的输出。")]
    output_id: Option<String>,
    #[schemars(description = "read：stdout 或 stderr，默认 stdout。")]
    stream: Option<String>,
    #[schemars(description = "edit：须唯一命中的原文。")]
    old: Option<String>,
    #[schemars(description = "edit：替换文本。")]
    new: Option<String>,
    #[schemars(description = "edit：读取时拿到的当前文件 sha256。")]
    sha256: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum TotpAction {
    Setup,
    Verify,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TotpRequest {
    action: TotpAction,
    host: Option<String>,
    #[schemars(description = "verify：一句话说明要做的事和失败后的回退。")]
    summary: Option<String>,
    #[schemars(description = "verify：用户提供的 6 位动态码。")]
    code: Option<String>,
    #[schemars(description = "verify：完成首次配对时传 setup 返回的 challenge。")]
    challenge: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostsRequest {
    pub host: Option<String>,
}

fn public_tree(host: &HostConfig, path: &str) -> bool {
    host.public_read_roots.iter().any(|root| {
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|tail| tail.starts_with('/'))
    })
}

/// Names that never read as ordinary: secrets first, convenience second.
fn sensitive(path: &str) -> bool {
    crate::classify::sensitive(path)
}

// Preserve reason/state and the MCP error bit; add one shape for refusals.
fn explain_run(body: &mut Value, alias: &str, host: Option<&HostConfig>) {
    let reason = body["reason"].as_str().unwrap_or_default().to_owned();
    let (message, hint) = match reason.as_str() {
        "read_only_runtime_unavailable" => {
            body["state"] = json!("not_started");
            (
                "沙箱不可用",
                format!("用 hosts(host=\"{alias}\") 查配置或 action=read；宿主执行需为 {alias} 开红窗后使用 argv。"),
            )
        }
        "service_not_authorized" => {
            body["allowed"] = json!(host.map_or(&[][..], |h| h.diagnostic_services.as_slice()));
            ("服务未授权", "从 allowed 选择完整 .service 名称。".into())
        }
        "red_window_required" => (
            "需要红窗",
            format!("用 totp(action=verify, host=\"{alias}\", summary, code) 开窗；硬件信息可用 hosts。"),
        ),
        _ => (reason.as_str(), "核对参数、主机配置或详细错误。".into()),
    };
    let code = reason.split(':').next().unwrap_or_default();
    body["code"] = json!(if !code.is_empty() && code.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
        code
    } else {
        "run_error"
    });
    body["message"] = json!(message);
    body["hint"] = json!(hint);
}

impl ClaudeSsh {
    /// stdio is one connection for the process; HTTP must name a logical session.
    fn session(&self, extensions: &rmcp::model::Extensions) -> String {
        if self.stdio {
            return "stdio".to_owned();
        }
        // The transport forwards request parts, so custom extensions live inside them.
        extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<SessionKey>())
            .map(|key| key.0.clone())
            .unwrap_or_default()
    }

    fn host(&self, alias: &str) -> Result<&HostConfig, String> {
        self.config
            .hosts
            .iter()
            .find(|h| h.alias == alias)
            .ok_or_else(|| {
                format!(
                    "未知主机别名 {alias}；可用别名：{}",
                    self.config.aliases().join("、")
                )
            })
    }

    fn red_grant(&self, session: &str, host: &str) -> Result<(&crate::auth::Auth, String), String> {
        if session.is_empty() {
            return Err("client_identity_required".into());
        }
        let auth = self.auth.as_deref().ok_or("red_window_required")?;
        let id = auth
            .active_window_id(session, host)
            .ok_or("red_window_required")?;
        Ok((auth, id))
    }

    async fn exec(
        &self,
        q: RunCall,
        session: String,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<Value>, String> {
        let host = self.host(&q.host)?;
        let (Some(auth), Some(cfg), true) = (&self.auth, &host.ssh, host.run_enabled) else {
            let reason = if self.auth.is_none() {
                "totp_not_configured"
            } else {
                "run_disabled"
            };
            let mut value = crate::run::not_started(&q.host, reason);
            value["hud"] = json!(format!("{} not_started · {reason}", q.host));
            return Ok(Json(value));
        };
        let request = crate::run::RunRequest {
            window_id: auth.active_window_id(&session, &q.host),
            host: q.host.clone(),
            argv: q.argv,
            language: q.language,
            source: q.source,
            cwd: q.cwd,
            timeout_ms: q.timeout_ms,
        };
        let mut result = crate::run::execute(
            auth,
            &session,
            &self.pool,
            &self.run_slots,
            &cancelled,
            (cfg, host.green_scripts.as_ref()),
            request,
            &self.cache,
        )
        .await?;
        let red = auth.remaining(&session, &q.host);
        result["sandbox"] = host.green_scripts.is_some().into();
        result["red"] = red.into();
        Ok(Json(result))
    }

    async fn read(
        &self,
        q: RunCall,
        session: String,
        extensions: rmcp::model::Extensions,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<Value>, String> {
        let host = q.host.clone();
        let offset = q.offset.unwrap_or(0);
        let limit = q.limit.unwrap_or(12288);
        if let Some(id) = q.output_id.as_deref() {
            let auth = self.auth.as_deref();
            let session_for_gate = session.clone();
            let mut page = self
                .cache
                .read(id, q.stream.as_deref(), offset, limit, |origin| {
                    let Some(auth) = auth else {
                        return Err("red_window_required".to_owned());
                    };
                    match auth.active_window_id(&session_for_gate, origin) {
                        Some(id) if auth.is_active(&id, &session_for_gate, origin) => Ok(()),
                        _ => Err("red_window_required".to_owned()),
                    }
                })?;
            let more = page.get("next_offset").is_some();
            let partial = page["partial"] == true;
            page["host"] = json!(host);
            page["hud"] = json!(format!(
                "{host} 输出续读 {offset}/{} 字节{}{}",
                page["retained_bytes"],
                if more { " · 还有更多" } else { "" },
                if partial { " · 留存不完整" } else { "" }
            ));
            return Ok(Json(page));
        }
        let path = q.path.clone().ok_or("action=read 需要 path 或 output_id")?;
        let entry = self.host(&host)?;
        let cfg = entry.ssh.as_ref().ok_or("此主机未配置 SSH")?;
        let target = if path == "/etc/os-release" {
            "/usr/lib/os-release".to_owned()
        } else {
            path
        };
        // Keep the general /proc classification (including edits) intact. Only exact
        // metadata reads use the helper's strict component-by-component no-follow mode.
        let metadata = crate::classify::PROC_METADATA.contains(&target.as_str());
        let gated = !metadata && sensitive(&target);
        let public = metadata
            || (!gated && (public_tree(entry, &target) || target == "/usr/lib/os-release"));
        if gated && self.red_grant(&session, &host).is_err() {
            return Err("red_window_required".into());
        }
        let fallback = ReadBudget {
            deadline: tokio::time::Instant::now() + crate::ssh::IO_BUDGET,
            cancelled,
        };
        let budget = extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<ReadBudget>())
            .unwrap_or(&fallback);
        let want_digest = !metadata
            && offset == 0
            && (entry.editable_files.contains(&target) || self.red_grant(&session, &host).is_ok());
        let (text, truncated, remote_sha) = tokio::select! {
            biased;
            _ = budget.cancelled.cancelled() => return Err("SSH 读取已取消".into()),
            _ = tokio::time::sleep_until(budget.deadline) => return Err("SSH 读取超时 (10s)".into()),
            result = async {
                let _permit = self.read_slots.acquire().await.map_err(|_| "读取队列已关闭")?;
                if tokio::time::Instant::now() >= budget.deadline {
                    return Err("SSH 读取超时 (10s)".into());
                }
                if gated && self.red_grant(&session, &host).is_err() {
                    return Err("red_window_required".into());
                }
                crate::ssh::read(&self.pool, &host, cfg, &target, offset, limit, budget.deadline, public, want_digest).await
            } => result?,
        };
        if truncated && text.is_empty() {
            return Err("limit 太小，无法容纳一个 UTF-8 字符".into());
        }
        use sha2::{Digest, Sha256};
        let sha256 = remote_sha.or_else(|| {
            (!metadata && offset == 0 && !truncated)
                .then(|| data_encoding::HEXLOWER.encode(&Sha256::digest(text.as_bytes())))
        });
        let mut body = json!({
            "host": host,
            "state": "ok",
            "path": target,
            "text": text,
            "truncated": truncated,
            "hud": format!("{host} 读取 {target} · {} 字符{}", text.chars().count(), if truncated { " · 未读完" } else { "" }),
        });
        if truncated {
            body["next_offset"] = json!(offset + text.len() as u64);
        }
        if let Some(sha256) = sha256 {
            body["sha256"] = json!(sha256);
        }
        Ok(Json(body))
    }

    async fn edit(&self, q: RunCall, session: String) -> Result<Json<Value>, String> {
        let entry = self.host(&q.host)?;
        let path = q.path.as_deref().ok_or("action=edit 需要 path")?;
        let cfg = entry.ssh.as_ref().ok_or("未配置 SSH")?;
        if !entry.editable_files.iter().any(|p| p == path) || crate::classify::protected(path) {
            self.red_grant(&session, &q.host)?;
        }
        let old = q.old.as_deref().ok_or("action=edit 需要 old")?;
        let new = q.new.as_deref().ok_or("action=edit 需要 new")?;
        let sha256 = q
            .sha256
            .as_deref()
            .ok_or("action=edit 需要读取时拿到的 sha256")?;
        let _permit = self.read_slots.try_acquire().map_err(|_| "繁忙，未执行")?;
        let mut result = crate::ssh::edit(
            &self.pool,
            &q.host,
            cfg,
            &crate::ssh::Edit {
                path,
                sha256,
                old,
                new,
            },
        )
        .await?;
        result["host"] = json!(q.host);
        result["state"] = json!("ok");
        result["hud"] = json!(format!(
            "{} 编辑 {} 第 {} 行 · {}",
            q.host,
            path,
            result["line"].as_u64().unwrap_or_default(),
            if result["changed"] == true {
                "已写入"
            } else {
                "无变化"
            }
        ));
        Ok(Json(result))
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
        Self {
            tool_router: Self::tool_router(),
            jobs: Default::default(),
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
        description = "在目标主机上工作。exec 和 start 均限 1 核 CPU 配额、256 MiB 内存、禁用 swap，红窗也不放宽。重型编译先用 hosts 指定主机查看资源余量，按余量选择构建配额，再在红窗内用 argv 启动目标机上已配置的独立构建服务并跟踪日志。限额内的后台任务用 start + job_id，随后同 ID status 查询或 cancel 请求取消；结果不明请勿自动重跑。action=diagnose + service 按需查询授权服务的当前状态、本次开机历史失败、自动重启计数、内存上限及日志可见性；action=exec 执行字面量 argv（程序名在第一个元素，需红窗），或配合 language+source 在只读沙箱里跑脚本（无需红窗）；action=read 读取远端 UTF-8 文件（给出 sha256 以便后续编辑），或只给 output_id 续读上次 run 留存的输出；action=edit 用 sha256+old+new 精确替换（UTF-8 文件≤1 MiB，old+new 合计≤8192 字节），仅 editable_files 内普通文件免红窗；其他编辑和敏感读取需要红窗。默认超时 30 秒，范围 3–300 秒。"
    )]
    async fn run(
        &self,
        Parameters(q): Parameters<RunCall>,
        extensions: rmcp::model::Extensions,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> rmcp::model::CallToolResult {
        use rmcp::model::CallToolResult;
        let alias = q.host.clone();
        let host = self.host(&alias).ok();
        let (mut body, error) = match self.dispatch(q, extensions, cancelled).await {
            Ok(Json(value)) => (value, false),
            Err(err) => (json!({"host":alias,"reason":err}), true),
        };
        if body.get("reason").is_some() {
            explain_run(&mut body, &alias, host);
        }
        if error {
            CallToolResult::structured_error(body)
        } else {
            CallToolResult::structured(body)
        }
    }

    async fn dispatch(
        &self,
        q: RunCall,
        extensions: rmcp::model::Extensions,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<Value>, String> {
        let session = self.session(&extensions);
        if q.service.is_some() && !matches!(q.action, Action::Diagnose) {
            return Err("service 仅用于 diagnose".into());
        }
        if matches!(q.action, Action::Start | Action::Status | Action::Cancel) {
            if session.is_empty() {
                return Err("client_identity_required".into());
            }
            let id = q
                .job_id
                .as_deref()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                })
                .ok_or("invalid_job_id")?;
            if q.path.is_some()
                || q.output_id.is_some()
                || q.old.is_some()
                || q.new.is_some()
                || q.sha256.is_some()
                || q.limit.is_some()
                || q.stream.is_some()
                || q.offset.is_some()
            {
                return Err("任务参数冲突".into());
            }
            let red = self.red_grant(&session, &q.host).is_ok();
            if !matches!(q.action, Action::Start) {
                if q.argv.is_some()
                    || q.language.is_some()
                    || q.source.is_some()
                    || q.cwd.is_some()
                    || q.timeout_ms.is_some()
                {
                    return Err("status/cancel 仅接受 host 和 job_id".into());
                }
                return self
                    .jobs
                    .query(
                        &session,
                        &q.host,
                        id,
                        matches!(q.action, Action::Cancel),
                        red,
                    )
                    .map(Json);
            }
            let host = self.host(&q.host)?;
            if !host.run_enabled || host.ssh.is_none() {
                return Err("run_disabled".into());
            }
            if q.argv.is_some() && !red {
                return Err("red_window_required".into());
            }
            if q.argv.is_none() && host.green_scripts.is_none() {
                return Err("read_only_runtime_unavailable".into());
            }
            let owner = self.clone();
            let name = q.host.clone();
            let key = id.to_owned();
            let session_copy = session.clone();
            return self
                .jobs
                .start(
                    &session,
                    &name,
                    &key,
                    q.argv.is_some(),
                    move |token| async move {
                        let mut value = owner.exec(q, session_copy, token).await?.0;
                        // The original authorization duration is stale by query time.
                        if let Some(obj) = value.as_object_mut() {
                            obj.remove("red");
                        }
                        Ok(value)
                    },
                )
                .map(Json);
        }
        if q.job_id.is_some() {
            return Err("job_id 仅用于 start/status/cancel".into());
        }
        match q.action {
            Action::Diagnose => {
                let host = self.host(&q.host)?;
                let unit = q.service.ok_or("diagnose 需要 service")?;
                if !host.diagnostic_services.contains(&unit) || !crate::service::valid(&unit) {
                    return Err("service_not_authorized".into());
                }
                let cfg = host.ssh.as_ref().ok_or("未配置 SSH")?;
                let _permit = self.read_slots.try_acquire().map_err(|_| "busy")?;
                let data = tokio::select! { biased;
                    _ = cancelled.cancelled() => return Err("cancelled".into()),
                    reply = crate::ssh::exchange(&self.pool,&q.host,cfg,crate::service::command(&unit),None,16384) => reply?,
                };
                crate::service::parse(&unit, &data).map(Json)
            }
            Action::Start | Action::Status | Action::Cancel => unreachable!(),
            Action::Exec => self.exec(q, session, cancelled).await,
            Action::Read => self.read(q, session, extensions, cancelled).await,
            Action::Edit => self.edit(q, session).await,
        }
    }

    #[tool(
        description = "按远端绝对路径上传或下载，每张票据独立验证 TOTP，不继承红窗。HTTP 下给 host、path、direction 时返回链接与临时密码，用户在自己的设备上输入密码和当前 TOTP 兑换；stdio 仅支持 download，须给 local_path 与 code，直接写到 MCP 进程所在机器，目标文件须尚不存在。"
    )]
    async fn transfer(
        &self,
        Parameters(q): Parameters<crate::transfer::Request>,
        cancelled: tokio_util::sync::CancellationToken,
    ) -> Result<Json<Value>, String> {
        let transfers = self.transfers.as_ref().ok_or("未配置传输授权")?;
        if !self.stdio {
            return transfers.issue(q).map(Json);
        }
        if q.local_path.is_none() || q.direction != crate::transfer::Direction::Download {
            return Err("stdio 不提供网页链接，仅支持 download + local_path + code".into());
        }
        tokio::select! { biased;
            _ = cancelled.cancelled() => Err("传输已取消".into()),
            result = transfers.save_local(q) => result.map(Json),
        }
    }

    #[tool(
        description = "配对与红窗。action=setup 仅在 HTTP 模式生成一次性配对（10 分钟过期，建议仅在回环地址访问）；stdio 请先通过 HTTP 配对或预置种子。HTTP 返回 challenge 和链接，不返回种子。action=verify 带 challenge 时校验 6 位码并把种子原子写入 totp_secret_file、当场生效；不带 challenge 时用 host、summary、code 开该会话在该主机的红窗。窗口实际启动时续期 300 秒，自开窗起最多 1800 秒。"
    )]
    async fn totp(
        &self,
        Parameters(q): Parameters<TotpRequest>,
        extensions: rmcp::model::Extensions,
    ) -> Result<Json<Value>, String> {
        let session = self.session(&extensions);
        let auth = self
            .auth
            .as_deref()
            .ok_or("尚未配置红窗；先在配置里加入 [auth]")?;
        if session.is_empty() {
            return Err(
                "client_identity_required：该传输没有可用的逻辑会话。HTTP 客户端需配置 \
                 X-Claude-SSH-Client-Instance（64 位十六进制随机串），服务端不会退回到共享窗口"
                    .into(),
            );
        }
        if matches!(q.action, TotpAction::Setup) {
            if auth.installed() {
                return Ok(Json(json!({
                    "state": "configured",
                    "hud": "TOTP 已配置；不会重新配对。如需更换，先删除种子文件并重启网关",
                })));
            }
            if self.stdio {
                return Err("stdio 不提供配对页面。请用相同配置启动 HTTP 模式完成配对，或预置 totp_secret_file，再重启 stdio。".into());
            }
            let (challenge, _) = auth.begin_pairing(&session).map_err(str::to_owned)?;
            let url = format!("{}/pair/{challenge}", auth.origin());
            return Ok(Json(json!({
                "state": "pairing",
                "challenge": challenge,
                "url": url,
                "expires_seconds": 600,
                "hud": format!("配对只在本地生成：请在电脑上打开 {url} 并用验证器录入，10 分钟内有效"),
            })));
        }
        let code = q.code.ok_or("verify 需要用户提供的 6 位动态码")?;
        if let Some(challenge) = q.challenge {
            auth.finish_pairing(&session, &challenge, &code)
                .map_err(str::to_owned)?;
            return Ok(Json(json!({
                "state": "paired",
                "hud": "TOTP 已绑定并写入种子文件；无需重启，立即可用",
            })));
        }
        let host = q.host.ok_or("verify 需要 host")?;
        let summary = q
            .summary
            .ok_or("verify 需要 summary：一句话说明动作与回退")?;
        if !self
            .config
            .hosts
            .iter()
            .any(|h| h.alias == host && h.ssh.is_some())
        {
            return Err("该别名不存在或未配置 SSH".into());
        }
        let mut value = auth
            .open_window(
                crate::auth::Scope::new(session.clone(), host.clone()),
                summary,
                &code,
            )
            .map_err(str::to_owned)?;
        let red = auth.remaining(&session, &host);
        value["host"] = json!(host);
        value["red"] = red.into();
        value["hud"] = json!(format!("{host} 红窗已开 · {red}s"));
        Ok(Json(value))
    }

    #[tool(
        description = "列出主机，以及本地连接状态、是否配置沙箱、红窗剩余秒数。指定 host 时建立或复用 SSH 连接并实时采样系统与资源用量；不指定则不建任何连接。"
    )]
    async fn hosts(
        &self,
        Parameters(request): Parameters<HostsRequest>,
        extensions: rmcp::model::Extensions,
    ) -> Result<Json<Value>, String> {
        let session = self.session(&extensions);
        let mut hosts = Vec::new();
        for host in &self.config.hosts {
            if request.host.as_ref().is_some_and(|id| id != &host.alias) {
                continue;
            }
            let mut entry = json!({"host": host.alias});
            if request.host.is_some() {
                let cfg = host.ssh.as_ref().ok_or("未配置 SSH")?;
                let deadline = tokio::time::Instant::now() + crate::ssh::IO_BUDGET;
                let socket = self.pool.socket(&host.alias, cfg, deadline).await?;
                let (system, usage) = self.hud.sample(socket, cfg).await?;
                entry["system"] = system;
                entry["usage"] = usage;
                entry["connected"] = true.into();
            } else {
                entry["connected"] = self.pool.existing(&host.alias).await.is_some().into();
            }
            let red = self
                .auth
                .as_ref()
                .map_or(0, |a| a.remaining(&session, &host.alias));
            entry["sandbox_configured"] = host.green_scripts.is_some().into();
            entry["sandbox"] = json!(
                host.green_scripts.is_some()
                    && host.run_enabled
                    && host.ssh.is_some()
                    && self.auth.is_some()
            );
            entry["system_info"] =
                json!(host.green_scripts.as_ref().is_some_and(|p| p.system_info));
            entry["diagnostic_services"] = json!(host.diagnostic_services);
            entry["red"] = red.into();
            hosts.push(entry);
        }
        if hosts.is_empty()
            && let Some(id) = request.host
        {
            return Err(format!(
                "未知主机别名 {id}；可用别名：{}",
                self.config.aliases().join("、")
            ));
        }
        let connected = hosts.iter().filter(|h| h["connected"] == true).count();
        Ok(Json(json!({
            "totp": self.auth.as_ref().is_some_and(|auth| auth.installed()),
            "hosts": hosts,
            "hud": format!("{} 台主机 · {connected} 已连接", hosts.len()),
        })))
    }
}

/// Render an otpauth URI as an inline SVG QR code.
fn qr_svg(data: &str) -> Option<String> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(240, 240)
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#111111"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .build(),
    )
}

/// Enrollment page for a pending pairing challenge. Served from loopback only and
/// never cached; the seed appears only inside the QR code, never as text.
pub(crate) fn pairing_page(secret: &str, ttl: u64) -> String {
    let uri = format!(
        "otpauth://totp/Claude-SSH:Claude-SSH?secret={secret}&issuer=Claude-SSH&algorithm=SHA1&digits=6&period=30"
    );
    let qr = qr_svg(&uri).unwrap_or_default();
    format!(
        concat!(
            "<!doctype html><meta charset=\"utf-8\">",
            "<meta name=\"referrer\" content=\"no-referrer\">",
            "<title>Claude-SSH 配对</title>",
            "<style>body{{font:16px/1.6 system-ui,sans-serif;margin:3rem auto;max-width:34rem;",
            "padding:0 1rem;text-align:center}}svg{{max-width:100%;height:auto}}",
            "p.note{{color:#555;text-align:left}}</style>",
            "<h1>绑定验证器</h1>",
            "<p>用验证器扫描下方二维码。账户 <code>Claude-SSH</code>，签发方 Claude-SSH。</p>",
            "<div>{qr}</div>",
            "<p class=\"note\">验证器类型：基于时间（TOTP）· SHA1 · 6 位 · 30 秒。",
            "本页不会被缓存，也不会写入日志；{ttl} 秒后过期，过期后重新运行 setup 即可。</p>",
            "<p class=\"note\">扫码后请在对话里回到 verify，输入验证器上显示的六位码完成绑定；",
            "在通过之前，网关不会保存任何种子。</p>"
        ),
        qr = qr,
        ttl = ttl,
    )
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ClaudeSsh {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("claude-ssh", env!("CARGO_PKG_VERSION")))
            .with_instructions("Claude-SSH 提供 hosts / run / transfer / totp 四个工具。argv 执行需要红窗（totp verify）；language+source 脚本在只读沙箱内运行无需红窗。读取和精确编辑通常直接执行，敏感路径需要红窗。")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_label_never_needs_a_bearer_credential() {
        let page = pairing_page("TESTSEED", 600);
        assert!(page.contains("<code>Claude-SSH</code>"));
        assert!(!page.contains("TESTSEED"));
        let qr = qr_svg("otpauth://totp/Claude-SSH:Claude-SSH?secret=TESTSEED&issuer=Claude-SSH&algorithm=SHA1&digits=6&period=30").unwrap();
        assert!(page.contains(&qr));
    }

    #[tokio::test]
    async fn stdio_setup_explains_http_instead_of_issuing_a_link() {
        let config = Arc::new(Config::default());
        let auth = crate::auth::Auth::new(&crate::auth::AuthConfig {
            principal: "test-only".into(),
            public_origin: "http://127.0.0.1:8810".into(),
            totp_secret_file: std::env::temp_dir().join(crate::auth::pending_id().unwrap()),
        })
        .unwrap();
        let server = ClaudeSsh::new(
            config.clone(),
            Arc::new(tokio::sync::Semaphore::new(2)),
            Arc::new(crate::pool::Pool::new(&config).unwrap()),
            Some(Arc::new(auth)),
            Arc::new(crate::run::Admission::new(false)),
            Arc::default(),
            Arc::default(),
            None,
            true,
        );
        let request = serde_json::from_value(json!({"action":"setup"})).unwrap();
        let Err(err) = server.totp(Parameters(request), Default::default()).await else {
            panic!("stdio must not issue a pairing link");
        };
        assert!(err.contains("HTTP") && err.contains("totp_secret_file"));
    }

    async fn hosts(args: Value) -> Result<Value, String> {
        let config = Arc::new(Config::default());
        let server = ClaudeSsh::new(
            config.clone(),
            Arc::new(tokio::sync::Semaphore::new(2)),
            Arc::new(crate::pool::Pool::new(&config).unwrap()),
            None,
            Arc::new(crate::run::Admission::new(false)),
            Arc::default(),
            Arc::default(),
            None,
            true,
        );
        let request = serde_json::from_value(args).map_err(|e| e.to_string())?;
        server
            .hosts(Parameters(request), rmcp::model::Extensions::default())
            .await
            .map(|r| r.0)
    }

    #[tokio::test]
    async fn lists_every_configured_alias_without_connecting() {
        let result = hosts(json!({})).await.unwrap();
        let entries = result["hosts"].as_array().unwrap();
        let names: Vec<_> = entries
            .iter()
            .map(|e| e["host"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["alpha", "beta", "gamma"]);
        assert!(
            entries
                .iter()
                .all(|e| e["connected"] == false && e["red"] == 0)
        );
        assert_eq!(result["hud"], "3 台主机 · 0 已连接");
    }

    #[tokio::test]
    async fn known_alias_requires_ssh_for_live_sampling() {
        assert_eq!(
            hosts(json!({"host":"alpha"})).await.unwrap_err(),
            "未配置 SSH"
        );
    }

    #[tokio::test]
    async fn rejects_unknown_alias_instead_of_substituting() {
        let error = hosts(json!({"host":"Alpha"})).await.unwrap_err();
        assert!(error.contains("Alpha") && error.contains("alpha"));
    }

    #[tokio::test]
    async fn refuses_removed_sample_parameter() {
        assert!(
            hosts(json!({"sample":true}))
                .await
                .unwrap_err()
                .contains("sample")
        );
    }

    #[test]
    fn only_sensitive_paths_need_a_window() {
        for path in [
            "/srv/app/.env",
            "/home/deploy/.ssh/id_rsa",
            "/etc/shadow",
            "/srv/certs/server.pem",
            "/opt/app/credentials.json",
            "/opt/app/secrets.yaml",
            "/opt/app/secrets/db.conf",
            "/home/deploy/.kube/config",
            "/home/deploy/.config/gcloud/application_default_credentials.json",
            "/proc/self/environ",
            "/srv/certs/truststore.jks",
        ] {
            assert!(sensitive(path), "{path}");
        }
        for path in [
            "/etc/os-release",
            "/usr/lib/os-release",
            "/var/log/nginx/error.log",
            "/srv/app/README.md",
            "/srv/app/src/main.rs",
            "/srv/app/credentials_checker.py",
            "/srv/app/credentials.rs",
            "/srv/app/secrets.rs",
            "/srv/app/secrets-guide.md",
            "/process/README.md",
        ] {
            assert!(!sensitive(path), "{path}");
        }
    }

    #[tokio::test]
    async fn sensitive_paths_are_gated_even_inside_public_read_roots() {
        let mut config = Config::default();
        let host = &mut config.hosts[0];
        host.public_read_roots = vec!["/srv/app".into()];
        host.ssh = Some(
            serde_json::from_value(json!({
                "address": "127.0.0.1", "port": 22, "user": "fixture",
                "identity_file": "/dev/null", "known_hosts_file": "/dev/null"
            }))
            .unwrap(),
        );
        let path = "/srv/app/credentials.json";
        assert!(public_tree(host, path));
        let request = serde_json::from_value(json!({
            "action": "read", "host": host.alias, "path": path
        }))
        .unwrap();
        let config = Arc::new(config);
        let server = ClaudeSsh::new(
            config.clone(),
            Arc::new(tokio::sync::Semaphore::new(2)),
            Arc::new(crate::pool::Pool::new(&config).unwrap()),
            None,
            Arc::new(crate::run::Admission::new(false)),
            Arc::default(),
            Arc::default(),
            None,
            true,
        );
        let result = server
            .read(
                request,
                "stdio".into(),
                rmcp::model::Extensions::default(),
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        assert_eq!(result.err().as_deref(), Some("red_window_required"));
    }
}
