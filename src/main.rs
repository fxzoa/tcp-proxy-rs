use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Instant;

use tcp_proxy_rs::config::{format_host_port, load_dotenv, Config};
use tcp_proxy_rs::guard::Guard;
use tcp_proxy_rs::logger::{Level, Logger};
use tcp_proxy_rs::proxy::{serve_forward, serve_health, serve_sni, ConnectionSet, ProxyContext};
use tcp_proxy_rs::sni::SniRouter;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> ExitCode {
    ExitCode::from(run().await)
}

async fn run() -> u8 {
    let Some((cfg, log)) = init_config_and_logger() else {
        return 1;
    };

    let ctx = ProxyContext {
        guard: Guard::new(cfg.allow_private_destinations, cfg.outbound_timeout),
        client_filter: cfg.client_filter.clone(),
        idle_timeout: cfg.idle_timeout,
        conns: ConnectionSet::new(cfg.max_connections),
        logger: log.clone(),
        started_at: Instant::now(),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let Some(handles) = spawn_listeners(&cfg, &ctx, &shutdown_rx, &log).await else {
        return 1;
    };

    print_banner(&cfg);
    if cfg.allow_private_destinations {
        log.warn("警告: ALLOW_PRIVATE_DESTINATIONS=true のため、プライベート宛先への転送が許可されています。");
    }

    wait_and_shutdown(handles, shutdown_tx, &ctx, cfg.shutdown_timeout, &log).await
}

fn init_config_and_logger() -> Option<(Config, Logger)> {
    let init_log = Logger::new_std(Level::Info);

    if let Err(err) = load_dotenv(".env") {
        init_log.error(format!("設定エラー: .env の読み込みに失敗しました: {err}"));
        return None;
    }

    let cfg = match Config::load(|name| std::env::var(name).ok()) {
        Ok(c) => c,
        Err(err) => {
            init_log.error(format!("設定エラー: {err}"));
            return None;
        }
    };

    let log = Logger::new_std(cfg.log_level);
    Some((cfg, log))
}

async fn bind_listener(addr_str: &str, label: &str, log: &Logger) -> Option<TcpListener> {
    let addr: SocketAddr = match addr_str.parse() {
        Ok(a) => a,
        Err(e) => {
            log.error(format!("{label}待受アドレスが不正です ({addr_str}): {e}"));
            return None;
        }
    };
    match TcpListener::bind(addr).await {
        Ok(l) => Some(l),
        Err(e) => {
            log.error(format!("{label}待受に失敗しました ({addr}): {e}"));
            None
        }
    }
}

async fn spawn_listeners(
    cfg: &Config,
    ctx: &ProxyContext,
    shutdown_rx: &watch::Receiver<bool>,
    log: &Logger,
) -> Option<Vec<tokio::task::JoinHandle<()>>> {
    let mut handles = Vec::new();

    for rule in &cfg.rules {
        let listener = bind_listener(&rule.listen, "", log).await?;
        handles.push(tokio::spawn(serve_forward(
            listener,
            rule.target_host.clone(),
            rule.target_port,
            ctx.clone(),
            shutdown_rx.clone(),
        )));
    }

    if let Some(sni) = &cfg.sni {
        let listener = bind_listener(&sni.listen, "SNI ", log).await?;
        let router = SniRouter::new(sni.routes.clone(), sni.default_target.clone());
        handles.push(tokio::spawn(serve_sni(listener, router, ctx.clone(), shutdown_rx.clone())));
    }

    if let Some(hport) = cfg.health_port {
        let haddr = format_host_port("0.0.0.0", hport);
        let listener = bind_listener(&haddr, "ヘルスチェック", log).await?;
        handles.push(tokio::spawn(serve_health(listener, ctx.clone(), shutdown_rx.clone())));
    }

    Some(handles)
}

async fn wait_and_shutdown(
    handles: Vec<tokio::task::JoinHandle<()>>,
    shutdown_tx: watch::Sender<bool>,
    ctx: &ProxyContext,
    shutdown_timeout: std::time::Duration,
    log: &Logger,
) -> u8 {
    let sig_name = wait_for_shutdown_signal().await;
    log.info(format!(
        "{sig_name} を受信しました。TCP プロキシ (PID: {}) を安全に終了します...",
        std::process::id()
    ));
    let _ = shutdown_tx.send(true);
    ctx.conns.stop_accepting();

    for h in handles {
        let _ = h.await;
    }

    if !ctx.conns.wait_with_timeout(shutdown_timeout).await {
        log.warn(format!(
            "{}ms 以内に接続が閉じなかったため、強制終了します。",
            shutdown_timeout.as_millis()
        ));
        ctx.conns.force_close_all();
        return 1;
    }

    log.info(format!(
        "TCP プロキシ (PID: {}) の全接続を切断し、正常終了しました。",
        std::process::id()
    ));
    0
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() -> &'static str {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("register SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("register SIGINT handler");
    tokio::select! {
        _ = sigterm.recv() => "SIGTERM",
        _ = sigint.recv() => "SIGINT",
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> &'static str {
    let _ = tokio::signal::ctrl_c().await;
    "SIGINT"
}

fn print_banner(c: &Config) {
    println!("====================================================");
    println!(" Rust TCP フォワードプロキシ (tcp-proxy-rs)");
    for rule in &c.rules {
        println!(" 転送ルール: {} -> {}:{}", rule.listen, rule.target_host, rule.target_port);
    }
    if let Some(sni) = &c.sni {
        println!(
            " SNI パススルー: {} (ルート {} 件, 既定: {})",
            sni.listen,
            sni.routes.len(),
            sni.default_target.as_deref().unwrap_or("なし")
        );
    }
    if let Some(hp) = c.health_port {
        println!(" ヘルスチェック: http://0.0.0.0:{hp}/health");
    }
    println!(" プライベート宛先許可: {}", c.allow_private_destinations);
    println!(" ログレベル: {}", c.log_level);
    println!("====================================================");
}
