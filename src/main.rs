//! Claude-SSH：回环 HTTP 网关或本机 stdio 服务。

mod auth;
mod classify;
mod config;
mod hud;
mod jobs;
mod mcp;
mod output;
mod pool;
mod reader;
mod run;
mod service;
mod ssh;
mod transfer;

use std::sync::Arc;

use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::mcp::ClaudeSsh;

async fn with_read_guard(
    cancelled: CancellationToken,
    next: impl Future<Output = axum::response::Response>,
) -> axum::response::Response {
    use futures_util::StreamExt;
    let guard = cancelled.drop_guard();
    // Stateful MCP returns SSE headers before the read finishes. Keep the guard
    // in the body stream, including while waiting for its very first event.
    next.await.map(move |body| {
        axum::body::Body::from_stream(body.into_data_stream().map(move |chunk| {
            let _keep_alive = &guard;
            chunk
        }))
    })
}

#[tokio::test]
async fn read_guard_follows_stream_until_disconnect() {
    use axum::body::{Body, Bytes};
    use futures_util::{StreamExt, stream};
    let token = CancellationToken::new();
    let body = Body::from_stream(
        stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(
            b"data: progress\n\n",
        ))])
        .chain(stream::pending()),
    );
    let response =
        with_read_guard(token.clone(), async { axum::response::Response::new(body) }).await;
    let mut stream = response.into_body().into_data_stream();
    assert!(!token.is_cancelled(), "read cancelled at response headers");
    assert!(stream.next().await.unwrap().is_ok());
    assert!(!token.is_cancelled());
    drop(stream);
    assert!(token.is_cancelled());
}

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
        .map(auth::Auth::load)
        .transpose()?
        .flatten()
        .map(Arc::new);
    let cancellation = CancellationToken::new();

    // Kelivo 1.3.5 用 2025-11-25 握手，并接受 JSON 回包。rmcp 的 json_response
    // 只在 legacy_session_mode=false 时生效（见 rmcp 的
    // json_response_ignored_in_legacy_session_mode 测试），所以这里关会话、
    // 保留旧协议版本协商，而不是打开 legacy_session_mode。
    let server_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(config.stateful_sessions)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_cancellation_token(cancellation.child_token());
    if config.stateful_sessions {
        tracing::info!("stateful sessions enabled: clients receive Mcp-Session-Id and SSE framing");
    }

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
                    req.extensions_mut().insert(mcp::ReadBudget {
                        deadline: tokio::time::Instant::now() + ssh::IO_BUDGET,
                        cancelled: cancelled.clone(),
                    });
                    // Authorization is per logical session, never per account.
                    let session = session_of(&req);
                    // Evidence for the client-compatibility question: what the client
                    // negotiated and whether the server could name a session.
                    if tracing::enabled!(tracing::Level::INFO) {
                        tracing::info!(
                            method = req.headers().get("mcp-method").and_then(|v| v.to_str().ok()).unwrap_or("-"),
                            protocol = req.headers().get("mcp-protocol-version").and_then(|v| v.to_str().ok()).unwrap_or("-"),
                            session = if session.is_empty() { "none" } else { session.as_str() },
                            "mcp request"
                        );
                    }
                    req.extensions_mut().insert(mcp::SessionKey(session));
                    with_read_guard(cancelled, next.run(req)).await
                },
            ));
    let auth_for_pairing = auth.clone();
    if let Some(auth) = auth {
        let identity = auth;
        router = router
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let identity = identity.clone();
                    async move {
                        // Prefer standard Bearer token; fall back to legacy principal header
                        // so older clients that can't set Authorization still work.
                        let expected = identity.principal.as_str();
                        let bearer_token = {
                            let mut it = req.headers().get_all(axum::http::header::AUTHORIZATION).iter();
                            let v = it.next().and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "));
                            v.filter(|_| it.next().is_none()).map(str::to_owned)
                        };
                        let legacy_token = {
                            let mut it = req.headers().get_all(auth::PRINCIPAL_HEADER).iter();
                            let v = it.next().and_then(|v| v.to_str().ok());
                            v.filter(|_| it.next().is_none()).map(str::to_owned)
                        };
                        let valid = match (bearer_token, legacy_token) {
                            (Some(t), _) => t == expected,
                            (None, Some(t)) => t == expected,
                            (None, None) => false,
                        };
                        if !valid {
                            use axum::response::IntoResponse;
                            return axum::http::StatusCode::UNAUTHORIZED.into_response();
                        }
                        next.run(req).await
                    }
                },
            ));
    }
    if let Some(transfers) = transfers {
        transfers.start_cleanup(cancellation.child_token());
        router = router.merge(transfer::routes(transfers));
    }
    if let Some(auth) = auth_for_pairing {
        use axum::response::IntoResponse;
        router = router.route(
            "/pair/{challenge}",
            axum::routing::get(
                move |axum::extract::Path(challenge): axum::extract::Path<String>| {
                    let auth = auth.clone();
                    async move {
                        match auth.pairing_secret(&challenge) {
                            Some((secret, ttl)) => (
                                axum::http::StatusCode::OK,
                                [
                                    (axum::http::header::CACHE_CONTROL, "no-store"),
                                    (
                                        axum::http::header::CONTENT_SECURITY_POLICY,
                                        "default-src 'none'; style-src 'unsafe-inline'",
                                    ),
                                    (axum::http::header::REFERRER_POLICY, "no-referrer"),
                                    (
                                        axum::http::header::CONTENT_TYPE,
                                        "text/html; charset=utf-8",
                                    ),
                                ],
                                mcp::pairing_page(&auth.principal, &secret, ttl),
                            )
                                .into_response(),
                            None => (
                                axum::http::StatusCode::NOT_FOUND,
                                "配对已过期；重新运行 totp setup",
                            )
                                .into_response(),
                        }
                    }
                },
            ),
        );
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

/// Name the logical session behind one HTTP request.
///
/// A server-confirmed `Mcp-Session-Id` is authoritative when the deployment is
/// stateful. Stateless deployments (including `2026-07-28`) carry no such id, so
/// the only per-instance identity left is a client-provisioned 256-bit secret.
/// A shared bearer token or a client name never identifies an instance, so an
/// unusable request gets an empty session and authorization is refused.
fn session_of(req: &axum::extract::Request) -> String {
    let header = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    if let Some(id) = header("mcp-session-id")
        && !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return format!("mcp:{id}");
    }
    if let Some(instance) = header(auth::CLIENT_INSTANCE_HEADER)
        && instance.len() == 64
        && instance.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return format!("client:{instance}");
    }
    String::new()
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
