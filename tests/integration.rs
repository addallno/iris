//! M1 集成测试：全走 loopback，不依赖外网。
//! 覆盖加密隧道、错误密码、SOCKS5、HTTP CONNECT 与认证失败封禁。

use base64::Engine;
use iris::client::Tunnel;
use iris::proto::addr::TargetAddr;
use iris::server::{serve_on, ServeConfig, Stats};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PW: &str = "integration-test-pw";
/// 单次 IO 等待上限：测试失败时快速报错，不在 CI 上挂死
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// 起一个原生 echo 服务，返回其地址。
async fn start_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 起 iris server（随机端口），返回实际监听地址。
async fn start_iris(password: &str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = ServeConfig {
        bind: "127.0.0.1".into(),
        port: addr.port(),
        password: password.into(),
    };
    tokio::spawn(async move {
        let _ = serve_on(l, cfg, std::sync::Arc::new(Stats::default())).await;
    });
    // 给 accept 循环一点启动时间
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

/// 带超时的 read_exact：服务端行为异常时立刻失败，而不是让测试永久挂起。
async fn read_exact(s: &mut TcpStream, buf: &mut [u8], what: &str) {
    tokio::time::timeout(IO_TIMEOUT, s.read_exact(buf))
        .await
        .unwrap_or_else(|_| panic!("读{what}超时"))
        .unwrap_or_else(|e| panic!("读{what}失败: {e}"));
}

/// 测试一：加密隧道回显。
#[tokio::test]
async fn tunnel_roundtrip_echo() {
    let echo = start_echo().await;
    let iris = start_iris(PW).await;
    let t = Tunnel::connect(&format!("127.0.0.1:{}", iris.port()), PW)
        .await
        .expect("握手应成功");
    let mut s = t
        .open_stream(TargetAddr::Ip(echo))
        .await
        .expect("建流应成功");
    s.write_all(b"hello iris").await.unwrap();
    let mut buf = [0u8; 10];
    tokio::time::timeout(IO_TIMEOUT, s.read_exact(&mut buf))
        .await
        .expect("隧道回显超时")
        .unwrap();
    assert_eq!(&buf, b"hello iris");
}

/// 测试二：错误密码必须在握手阶段被拒绝。
#[tokio::test]
async fn tunnel_wrong_password_fails() {
    let iris = start_iris(PW).await;
    let r = Tunnel::connect(&format!("127.0.0.1:{}", iris.port()), "wrong-pw").await;
    assert!(r.is_err(), "错误密码必须握手失败");
}

/// SOCKS5 完整握手 + CONNECT，返回回显结果。
async fn socks5_roundtrip(auth: &str, payload: &[u8]) -> Vec<u8> {
    let echo = start_echo().await;
    let iris = start_iris(PW).await;
    let mut s = TcpStream::connect(("127.0.0.1", iris.port()))
        .await
        .unwrap();
    // greeting: VER=5, NMETHODS=1, METHOD=0x02
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut b = [0u8; 2];
    read_exact(&mut s, &mut b, "方法选择").await;
    assert_eq!(b, [0x05, 0x02], "server 应选 method 2");
    // 认证: VER=1, ULEN, UNAME, PLEN, PASSWD（ULEN=0，用户名为空）
    let mut auth_msg = vec![0x01, 0x00, auth.len() as u8];
    auth_msg.extend_from_slice(auth.as_bytes());
    s.write_all(&auth_msg).await.unwrap();
    let mut ab = [0u8; 2];
    read_exact(&mut s, &mut ab, "认证应答").await;
    assert_eq!(ab, [0x01, 0x00], "认证应通过");
    // CONNECT 请求: VER=5 CMD=1 RSV=0 ATYP=1(IPv4) + ip + port
    let IpAddr::V4(v4) = echo.ip() else {
        panic!("echo 服务应为 IPv4 地址");
    };
    let ip = v4.octets();
    let port = echo.port().to_be_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port);
    s.write_all(&req).await.unwrap();
    let mut rb = [0u8; 10];
    // SOCKS5 IPv4 应答固定 10 字节：只读 4 字节会把 BND.ADDR/PORT 当回显读走
    read_exact(&mut s, &mut rb, "CONNECT 应答").await;
    assert_eq!(rb[0..2], [0x05, 0x00], "应答成功");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    read_exact(&mut s, &mut out, "明文回显").await;
    out
}

/// 测试三：SOCKS5 明文回显。
#[tokio::test]
async fn socks5_roundtrip_ok() {
    let out = socks5_roundtrip(PW, b"socks5-data").await;
    assert_eq!(&out, b"socks5-data");
}

/// 测试四：HTTP CONNECT 无认证 407 / 有认证 200 + 回显。
#[tokio::test]
async fn http_connect_ok_and_407() {
    let echo = start_echo().await;
    let iris = start_iris(PW).await;
    let addr = format!("127.0.0.1:{}", iris.port());
    let target = format!("{}:{}", echo.ip(), echo.port());
    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("u:{PW}"));

    // 无认证 → 407
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(IO_TIMEOUT, s.read(&mut buf))
        .await
        .expect("407 应答超时")
        .unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(
        head.starts_with("HTTP/1.1 407"),
        "无认证应 407，得到: {head}"
    );

    // 有认证 → 200 + 回显
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {b64}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(IO_TIMEOUT, s.read(&mut buf))
        .await
        .expect("200 应答超时")
        .unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "认证后应 200，得到: {head}"
    );
    s.write_all(b"http-data").await.unwrap();
    let mut out = [0u8; 9];
    read_exact(&mut s, &mut out, "HTTP 回显").await;
    assert_eq!(&out, b"http-data");
}

/// 测试五：5 次认证失败后封禁，第 6 次即使密码正确也被拒。
#[tokio::test]
async fn ban_after_5_failures() {
    let iris = start_iris(PW).await;
    let addr = format!("127.0.0.1:{}", iris.port());
    // 连续 5 次错误密码 SOCKS5 认证失败
    for _ in 0..5 {
        let mut s = TcpStream::connect(&addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut b = [0u8; 2];
        read_exact(&mut s, &mut b, "方法选择").await;
        // ULEN=0、PLEN=1、PASSWD=b'x'，与 PW 不符
        s.write_all(&[0x01, 0x00, 0x01, b'x']).await.unwrap();
        let mut ab = [0u8; 2];
        read_exact(&mut s, &mut ab, "认证失败应答").await;
        assert_eq!(ab, [0x01, 0x01], "错误密码应认证失败");
    }
    // 第 6 次：即使密码正确也应被拒（连接被直接关闭或不选 method）
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut b = [0u8; 2];
    let r = tokio::time::timeout(IO_TIMEOUT, s.read_exact(&mut b)).await;
    // Err（连接被关或超时）也算被拒
    if let Ok(Ok(_)) = r {
        assert_ne!(b, [0x05, 0x02], "封禁后不应再进入认证");
    }
}

/// serve 收到 SIGTERM 时应打印退出统计收据
#[test]
fn serve_sigterm_prints_exit_stats() {
    use std::process::{Command, Stdio};
    use std::time::Duration;
    let mut child = Command::new(env!("CARGO_BIN_EXE_iris"))
        .args([
            "serve",
            "--bind",
            "127.0.0.1",
            "--port",
            "0",
            "--password",
            "pw",
        ])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("启动 iris serve");
    // 给服务端启动时间，然后发 SIGTERM
    std::thread::sleep(Duration::from_millis(500));
    // 若已提前退出则直接报错
    if let Ok(Some(status)) = child.try_wait() {
        let out = child.wait_with_output().unwrap();
        panic!(
            "serve 意外退出: {status}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let out = child.wait_with_output().expect("等待 serve 退出");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("监听 127.0.0.1:0 · 隧道/双协议"),
        "应有启动收据，stderr: {stderr}"
    );
    assert!(
        stderr.contains("退出 共"),
        "SIGTERM 后应打印退出统计，stderr: {stderr}"
    );
    assert!(stderr.contains("连接"), "统计应含连接: {stderr}");
}
