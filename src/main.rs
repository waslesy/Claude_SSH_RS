//! Claude-SSH：回环 HTTP 网关或本机 stdio 服务。

mod auth;
mod config;
mod hud;
mod mcp;
mod output;
mod pool;
mod reader;
mod run;
mod ssh;
mod transfer;

use std::sync::Arc;

use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::mcp::ClaudeSsh;

// The I/O-bound gateway does not need one worker per available CPU.
#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let stdio = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--stdio" => true,
        _ => anyhow::bail!("usage: claude-ssh [--stdio]"),
    };
    let writer: fn() -> Box<dyn std::io::Write> = if stdio {
        || Box::new(std::io::stderr())
    } else {
        || Box::new(std::io::stdout())
    };
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = Arc::new(Config::load()?);
    let auth = config
        .auth
        .as_ref()
        .map(auth::Auth::new)
        .transpose()?
        .map(Arc::new);
    let cancellation = CancellationToken::new();

    // Kelivo 1.3.5 用 2025-11-25 握手，并接受 JSON 回包。rmcp 的 json_response
    // 只在 legacy_session_mode=false 时生效（见 rmcp 的
    // json_response_ignored_in_legacy_session_mode 测试），所以这里关会话、
    // 保留旧协议版本协商，而不是打开 legacy_session_mode。
    let server_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_cancellation_token(cancellation.child_token());

    let pool = Arc::new(pool::Pool::new(&config)?);
    let transfers = auth.as_ref().map(|auth| {
        Arc::new(transfer::Transfers::new(
            auth.clone(),
            config.clone(),
            pool.clone(),
        ))
    });
    let handler = ClaudeSsh::new(
        config.clone(),
        Arc::new(tokio::sync::Semaphore::new(2)),
        pool.clone(),
        auth.clone(),
        Arc::new(run::Admission::new(config.queue_runs)),
        Arc::new(output::Cache::default()),
        Arc::new(hud::Hud::default()),
        transfers.clone(),
        stdio,
    );
    if stdio {
        use rmcp::ServiceExt;
        handler
            .serve(rmcp::transport::stdio())
            .await?
            .waiting()
            .await?;
        pool.shutdown().await;
        return Ok(());
    }
    let service: StreamableHttpService<ClaudeSsh, LocalSessionManager> = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Default::default(),
        server_config,
    );

    let mut router =
        axum::Router::new()
            .route_service("/mcp", service)
            .layer(axum::middleware::from_fn(
                |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                    let cancelled = CancellationToken::new();
                    let _guard = cancelled.clone().drop_guard();
                    req.extensions_mut().insert(mcp::ReadBudget {
                        deadline: tokio::time::Instant::now() + ssh::IO_BUDGET,
                        cancelled,
                    });
                    next.run(req).await
                },
            ));
    if let Some(auth) = auth {
        let identity = auth.clone();
        router = router
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let identity = identity.clone();
                    async move {
                        let mut headers = req.headers().get_all(auth::PRINCIPAL_HEADER).iter();
                        let valid = headers.next().and_then(|v| v.to_str().ok())
                            == Some(identity.principal.as_str())
                            && headers.next().is_none();
                        if !valid {
                            use axum::response::IntoResponse;
                            return axum::http::StatusCode::UNAUTHORIZED.into_response();
                        }
                        next.run(req).await
                    }
                },
            ))
            .merge(auth::routes(auth));
    }
    if let Some(transfers) = transfers {
        transfers.start_cleanup(cancellation.child_token());
        router = router.merge(transfer::routes(transfers));
    }
    let listener = tokio::net::TcpListener::bind(config.listen_addr()?).await?;

    tracing::info!(
        listen = %listener.local_addr()?,
        aliases = ?config.aliases(),
        "claude-ssh listening"
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal(cancellation.clone()))
        .await?;

    pool.shutdown().await;
    Ok(())
}

async fn shutdown_signal(cancellation: CancellationToken) {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = interrupt => {},
        _ = terminate => {},
    }

    tracing::info!("shutting down");
    cancellation.cancel();
}
