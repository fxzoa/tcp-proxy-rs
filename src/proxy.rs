use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};

use crate::config::split_host_port;
use crate::guard::{Guard, IpFilter};
use crate::logger::Logger;
use crate::sni::{parse_client_hello_sni, SniResult, SniRouter};

const RELAY_BUF_SIZE: usize = 32 * 1024;
const MAX_SNI_PEEK_BYTES: usize = 16 * 1024;
const SNI_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

/// グレースフルシャットダウン待機上限を超過したことを示すエラー。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownTimeout;

impl std::fmt::Display for ShutdownTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("graceful shutdown timed out")
    }
}

impl std::error::Error for ShutdownTimeout {}

/// アクティブ接続数の追跡・上限制御・停止待機を管理する。
#[derive(Clone)]
pub struct ConnectionSet {
    inner: Arc<ConnInner>,
}

struct ConnInner {
    active: AtomicUsize,
    stopped: AtomicBool,
    max: usize,
    zero_notify: Notify,
    force_close: Notify,
}

pub struct ConnGuard {
    inner: Arc<ConnInner>,
}

impl ConnGuard {
    pub async fn wait_force_close(&self) {
        self.inner.force_close.notified().await;
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.inner.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.zero_notify.notify_waiters();
        }
    }
}

impl ConnectionSet {
    pub fn new(max: usize) -> Self {
        Self {
            inner: Arc::new(ConnInner {
                active: AtomicUsize::new(0),
                stopped: AtomicBool::new(false),
                max,
                zero_notify: Notify::new(),
                force_close: Notify::new(),
            }),
        }
    }

    pub fn try_acquire(&self) -> Option<ConnGuard> {
        if self.inner.stopped.load(Ordering::Acquire) {
            return None;
        }
        loop {
            let cur = self.inner.active.load(Ordering::Acquire);
            if self.inner.stopped.load(Ordering::Acquire) {
                return None;
            }
            if self.inner.max > 0 && cur >= self.inner.max {
                return None;
            }
            if self
                .inner
                .active
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if self.inner.stopped.load(Ordering::Acquire) {
                    if self.inner.active.fetch_sub(1, Ordering::AcqRel) == 1 {
                        self.inner.zero_notify.notify_waiters();
                    }
                    return None;
                }
                return Some(ConnGuard {
                    inner: Arc::clone(&self.inner),
                });
            }
        }
    }

    pub fn len(&self) -> usize {
        self.inner.active.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stop_accepting(&self) {
        self.inner.stopped.store(true, Ordering::Release);
    }

    pub async fn wait_with_timeout(&self, dur: Duration) -> bool {
        let wait_fut = async {
            loop {
                let notified = self.inner.zero_notify.notified();
                if self.is_empty() {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(dur, wait_fut).await.is_ok()
    }

    pub fn force_close_all(&self) {
        self.inner.stopped.store(true, Ordering::Release);
        self.inner.force_close.notify_waiters();
    }
}

/// 共有ランタイムコンテキスト。
#[derive(Clone)]
pub struct ProxyContext {
    pub guard: Guard,
    pub client_filter: IpFilter,
    pub idle_timeout: Duration,
    pub conns: ConnectionSet,
    pub logger: Logger,
    pub started_at: Instant,
}

/// 固定宛先フォワードの待受ループ。
pub async fn serve_forward(
    listener: TcpListener,
    target_host: String,
    target_port: u16,
    ctx: ProxyContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let target_label = format!("{target_host}:{target_port}");
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((client_stream, peer)) => {
                        if !ctx.client_filter.allow(peer.ip()) {
                            ctx.logger.warn(format!("[TCP] 許可されていない接続元を拒否しました: {peer}"));
                            continue;
                        }
                        let Some(conn_guard) = ctx.conns.try_acquire() else {
                            ctx.logger.warn(format!("[TCP] 接続数上限または停止処理中のため拒否しました: {peer}"));
                            continue;
                        };
                        let ctx_c = ctx.clone();
                        let host_c = target_host.clone();
                        let label_c = target_label.clone();
                        tokio::spawn(async move {
                            let start = Instant::now();
                            let _ = client_stream.set_nodelay(true);
                            let upstream = match ctx_c.guard.connect_tcp(&host_c, target_port).await {
                                Ok(s) => s,
                                Err(e) => {
                                    ctx_c.logger.warn(format!("[TCP] 宛先接続失敗 ({peer} -> {label_c}): {e}"));
                                    return;
                                }
                            };
                            ctx_c.logger.debug(format!("[TCP] 接続開始: {peer} -> {label_c}"));
                            let (c2u, u2c) = relay_bidirectional(client_stream, upstream, ctx_c.idle_timeout, &conn_guard).await;
                            ctx_c.logger.info(format!(
                                "[TCP] {peer} -> {label_c} up={c2u}B down={u2c}B {:.1}ms",
                                start.elapsed().as_secs_f64() * 1000.0
                            ));
                        });
                    }
                    Err(e) => {
                        ctx.logger.error(format!("[TCP] accept エラー: {e}"));
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
}

/// TLS SNI パススルー待受ループ（TLS 終端せず先頭 ClientHello の SNI で振分）。
pub async fn serve_sni(
    listener: TcpListener,
    router: SniRouter,
    ctx: ProxyContext,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut client_stream, peer)) => {
                        if !ctx.client_filter.allow(peer.ip()) {
                            ctx.logger.warn(format!("[SNI] 許可されていない接続元を拒否しました: {peer}"));
                            continue;
                        }
                        let Some(conn_guard) = ctx.conns.try_acquire() else {
                            ctx.logger.warn(format!("[SNI] 接続数上限または停止処理中のため拒否しました: {peer}"));
                            continue;
                        };
                        let ctx_c = ctx.clone();
                        let router_c = router.clone();
                        tokio::spawn(async move {
                            let start = Instant::now();
                            let _ = client_stream.set_nodelay(true);
                            let (prefix, sni_name) = match read_sni_prefix(&mut client_stream).await {
                                Ok(res) => res,
                                Err(e) => {
                                    ctx_c.logger.debug(format!("[SNI] 先頭データ読込失敗 ({peer}): {e}"));
                                    return;
                                }
                            };
                            let Some(target) = router_c.resolve(sni_name.as_deref()) else {
                                ctx_c.logger.warn(format!(
                                    "[SNI] ルート未一致のため切断しました ({peer}, sni={:?})",
                                    sni_name
                                ));
                                return;
                            };
                            let Ok((target_host, target_port)) = split_host_port(target) else {
                                ctx_c.logger.error(format!("[SNI] 不正なターゲット定義: {target}"));
                                return;
                            };
                            let mut upstream = match ctx_c.guard.connect_tcp(&target_host, target_port).await {
                                Ok(s) => s,
                                Err(e) => {
                                    ctx_c.logger.warn(format!("[SNI] 宛先接続失敗 ({peer} -> {target}): {e}"));
                                    return;
                                }
                            };
                            if !prefix.is_empty() {
                                if let Err(e) = upstream.write_all(&prefix).await {
                                    ctx_c.logger.warn(format!("[SNI] ClientHello 転送失敗 ({peer} -> {target}): {e}"));
                                    return;
                                }
                            }
                            let (c2u, u2c) = relay_bidirectional(client_stream, upstream, ctx_c.idle_timeout, &conn_guard).await;
                            ctx_c.logger.info(format!(
                                "[SNI] {peer} sni={} -> {target} up={}B down={u2c}B {:.1}ms",
                                sni_name.as_deref().unwrap_or("-"),
                                c2u + prefix.len() as u64,
                                start.elapsed().as_secs_f64() * 1000.0
                            ));
                        });
                    }
                    Err(e) => {
                        ctx.logger.error(format!("[SNI] accept エラー: {e}"));
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
}

async fn read_sni_prefix(stream: &mut TcpStream) -> std::io::Result<(Vec<u8>, Option<String>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + SNI_PEEK_TIMEOUT;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok((buf, None));
        }
        let n = match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok((buf, None)),
        };
        if n == 0 {
            return Ok((buf, None));
        }
        buf.extend_from_slice(&tmp[..n]);
        match parse_client_hello_sni(&buf) {
            SniResult::ServerName(name) => return Ok((buf, Some(name))),
            SniResult::NotTls => return Ok((buf, None)),
            SniResult::NeedMore if buf.len() >= MAX_SNI_PEEK_BYTES => return Ok((buf, None)),
            SniResult::NeedMore => continue,
        }
    }
}

/// 軽量 HTTP ヘルスチェックサーバー（`GET /health` で JSON を返す）。
pub async fn serve_health(listener: TcpListener, ctx: ProxyContext, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                if let Ok((mut stream, _)) = accepted {
                    let active = ctx.conns.len();
                    let uptime = ctx.started_at.elapsed().as_secs_f64();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
                        let body = format!(
                            "{{\"status\":\"ok\",\"active_connections\":{active},\"uptime\":{uptime:.3}}}\n"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-cache, no-store, must-revalidate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    }
}

/// 2 つの TCP ストリームを双方向中継し、共有アイドルタイムアウト・半クローズ・強制切断に対応する。
async fn relay_bidirectional(
    a: TcpStream,
    b: TcpStream,
    idle: Duration,
    guard: &ConnGuard,
) -> (u64, u64) {
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let activity = Arc::new(Notify::new());

    let act1 = Arc::clone(&activity);
    let c2u = async move {
        let res = copy_with_activity(&mut ar, &mut bw, &act1).await;
        if res.is_ok() {
            let _ = bw.shutdown().await;
        }
        res.unwrap_or(0)
    };

    let act2 = Arc::clone(&activity);
    let u2c = async move {
        let res = copy_with_activity(&mut br, &mut aw, &act2).await;
        if res.is_ok() {
            let _ = aw.shutdown().await;
        }
        res.unwrap_or(0)
    };

    let idle_fut = async {
        if idle.is_zero() {
            std::future::pending::<()>().await;
        } else {
            loop {
                tokio::select! {
                    _ = activity.notified() => continue,
                    _ = tokio::time::sleep(idle) => break,
                }
            }
        }
    };

    let relay_fut = async { tokio::join!(c2u, u2c) };

    tokio::select! {
        counts = relay_fut => counts,
        _ = idle_fut => (0, 0),
        _ = guard.wait_force_close() => (0, 0),
    }
}

async fn copy_with_activity<R, W>(reader: &mut R, writer: &mut W, activity: &Notify) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        activity.notify_waiters();
        writer.write_all(&buf[..n]).await?;
        activity.notify_waiters();
        total += n as u64;
    }
}
