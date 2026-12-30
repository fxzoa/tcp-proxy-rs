use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tcp_proxy_rs::guard::{Guard, IpFilter};
use tcp_proxy_rs::logger::Logger;
use tcp_proxy_rs::proxy::{serve_forward, serve_health, serve_sni, ConnectionSet, ProxyContext};
use tcp_proxy_rs::sni::SniRouter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn spawn_echo_server(prefix: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let _ = s.write_all(prefix).await;
                let _ = s.write_all(&buf[..n]).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

fn make_ctx(allow_private: bool) -> ProxyContext {
    ProxyContext {
        guard: Guard::new(allow_private, Duration::from_secs(5)),
        client_filter: IpFilter::default(),
        idle_timeout: Duration::from_secs(5),
        conns: ConnectionSet::new(64),
        logger: Logger::discard(),
        started_at: Instant::now(),
    }
}

fn build_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext_data = Vec::new();
    let list_len = (1 + 2 + sni_bytes.len()) as u16;
    sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_data.push(0x00);
    sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(sni_bytes);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext_data);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0);
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hello.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hl = hello.len();
    hs.push(((hl >> 16) & 0xff) as u8);
    hs.push(((hl >> 8) & 0xff) as u8);
    hs.push((hl & 0xff) as u8);
    hs.extend_from_slice(&hello);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[tokio::test]
async fn fixed_tcp_forward_and_ssrf_block() {
    let backend = spawn_echo_server(b"ECHO:").await;

    let ln_allow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_allow = ln_allow.local_addr().unwrap();
    let (tx1, rx1) = watch::channel(false);
    tokio::spawn(serve_forward(
        ln_allow,
        backend.ip().to_string(),
        backend.port(),
        make_ctx(true),
        rx1,
    ));

    let mut sock = TcpStream::connect(proxy_allow).await.unwrap();
    sock.write_all(b"hello-tcp").await.unwrap();
    sock.shutdown().await.unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"ECHO:hello-tcp");
    let _ = tx1.send(true);

    // SSRF ガード有効時は 127.0.0.1 への接続を遮断
    let ln_block = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_block = ln_block.local_addr().unwrap();
    let (tx2, rx2) = watch::channel(false);
    tokio::spawn(serve_forward(
        ln_block,
        backend.ip().to_string(),
        backend.port(),
        make_ctx(false),
        rx2,
    ));
    let mut sock2 = TcpStream::connect(proxy_block).await.unwrap();
    let mut out2 = Vec::new();
    sock2.read_to_end(&mut out2).await.unwrap();
    assert!(out2.is_empty());
    let _ = tx2.send(true);
}

#[tokio::test]
async fn sni_passthrough_routes_without_terminating_tls() {
    let back_a = spawn_echo_server(b"A:").await;
    let back_b = spawn_echo_server(b"B:").await;
    let router = SniRouter::new(
        vec![
            ("alpha.test".to_owned(), back_a.to_string()),
            ("*.beta.test".to_owned(), back_b.to_string()),
        ],
        None,
    );

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sni_addr = ln.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_sni(ln, router, make_ctx(true), rx));

    let hello_a = build_client_hello("alpha.test");
    let mut s1 = TcpStream::connect(sni_addr).await.unwrap();
    s1.write_all(&hello_a).await.unwrap();
    s1.shutdown().await.unwrap();
    let mut out1 = Vec::new();
    s1.read_to_end(&mut out1).await.unwrap();
    assert!(out1.starts_with(b"A:"));
    assert_eq!(&out1[2..], hello_a.as_slice());

    let hello_b = build_client_hello("sub.beta.test");
    let mut s2 = TcpStream::connect(sni_addr).await.unwrap();
    s2.write_all(&hello_b).await.unwrap();
    s2.shutdown().await.unwrap();
    let mut out2 = Vec::new();
    s2.read_to_end(&mut out2).await.unwrap();
    assert!(out2.starts_with(b"B:"));
    assert_eq!(&out2[2..], hello_b.as_slice());

    let _ = tx.send(true);
}

#[tokio::test]
async fn health_endpoint_returns_ok_json() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_addr = ln.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_health(ln, make_ctx(false), rx));

    let mut s = TcpStream::connect(health_addr).await.unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK"));
    assert!(out.contains("\"status\":\"ok\""));
    let _ = tx.send(true);
}
