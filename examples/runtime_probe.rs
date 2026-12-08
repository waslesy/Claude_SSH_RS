//! Local acceptance server only; not linked into the production binary.
use rmcp::{
    ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
const PY: &str = include_str!("runtime_probe/audit.py");
const JS: &str = include_str!("runtime_probe/audit.js");
#[derive(Clone)]
struct Probe {
    tool_router: ToolRouter<Self>,
    busy: Arc<AtomicBool>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Lang {
    Python,
    Js,
}
#[derive(Deserialize, JsonSchema)]
struct Request {
    language: Lang,
    source: String,
}
struct Slot(Arc<AtomicBool>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release)
    }
}
#[tool_router]
impl Probe {
    #[tool(
        description = "Run the shipped dependency audit in native Python or JavaScript. Source must match the shipped fixture; no Bash intermediary."
    )]
    async fn probe(&self, Parameters(q): Parameters<Request>) -> Result<String, String> {
        let (exe, flags, expected) = match q.language {
            Lang::Python => ("/usr/bin/python3".to_owned(), vec!["-I", "-"], PY),
            Lang::Js => (
                std::env::var("PROBE_NODE").unwrap_or("/usr/bin/node".into()),
                vec!["--max-old-space-size=48", "-"],
                JS,
            ),
        };
        if q.source != expected {
            return Err("unapproved_test_source".into());
        }
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err("busy: not_started".into());
        }
        let slot = Slot(self.busy.clone());
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let mut child = Command::new("/usr/bin/timeout")
                .args(["-k", "1", "5", &exe])
                .args(flags)
                .env_remove("NODE_OPTIONS")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())?;
            let sent = child.stdin.take().unwrap().write_all(expected.as_bytes());
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            sent.map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "{}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            String::from_utf8(out.stdout).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }
}
#[tool_handler(router=self.tool_router)]
impl ServerHandler for Probe {}
#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let busy = Arc::new(AtomicBool::new(false));
    let s: StreamableHttpService<Probe, LocalSessionManager> = StreamableHttpService::new(
        move || {
            Ok(Probe {
                tool_router: Probe::tool_router(),
                busy: busy.clone(),
            })
        },
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("{}", l.local_addr()?);
    axum::serve(l, axum::Router::new().route_service("/mcp", s)).await?;
    Ok(())
}
