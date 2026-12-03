//! 服务端：单端口按首字节分流 加密(IR) / SOCKS5 / HTTP CONNECT。

use crate::dns;
use crate::proto::addr::TargetAddr;
use crate::proto::frame::{Frame, FrameReader, FrameWriter};
use crate::proto::handshake::{server_handshake, MAGIC};
use crate::util;
use base64::Engine as _;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

/// 运行统计：连接数 / 收字节 / 发字节（相对客户端视角）
#[derive(Debug, Default)]
pub struct Stats {
    pub conns: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
}

impl Stats {
    fn inc_conn(&self) {
        self.conns.fetch_add(1, Ordering::Relaxed);
    }
    fn add_rx(&self, n: u64) {
        self.rx_bytes.fetch_add(n, Ordering::Relaxed);
    }
    fn add_tx(&self, n: u64) {
        self.tx_bytes.fetch_add(n, Ordering::Relaxed);
    }
    /// 格式化退出收据
    pub fn summary(&self) -> String {
        format!(
            "退出 共 {} 连接 / 收 {} B / 发 {} B",
            self.conns.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
        )
    }
}

/// 出站连接超时
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 出站解析预算：与连接预算分开，慢 DNS 不再吃光连接时间
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// 认证失败封禁阈值与时长
const MAX_FAILS: u8 = 5;
const BAN_SECS: u64 = 60;
/// 并发流上限
const MAX_STREAMS: usize = 4096;
/// 加密路 90s 无帧判死（客户端 PING 30s，三次未达即断）
const TUNNEL_IDLE: Duration = Duration::from_secs(90);
/// 等待连接首字节超时
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP 请求头上限
const MAX_HTTP_HEAD: usize = 8192;
/// 目标域名上限，与 `TargetAddr::encode` 的 255B 上限一致；
/// HTTP CONNECT 的 Host 由不可信端构造，入口层必须先校验，绝不能让 encode panic 逃逸。
const MAX_HOST_LEN: usize = 255;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub bind: String,
    pub port: u16,
    pub password: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Tunnel,
    Socks5,
    Http,
    Drop,
}

/// 按连接首字节分类
fn classify(b: u8) -> Kind {
    match b {
        0x49 => Kind::Tunnel, // 'I'，第二字节须为 'R'
        0x05 => Kind::Socks5,
        b'C' | b'G' | b'P' | b'H' | b'O' | b'T' | b'D' | b'E' | b'U' | b'L' => Kind::Http,
        _ => Kind::Drop,
    }
}

struct BanState {
    fails: u8,
    banned_until: Option<Instant>,
}

type Bans = Arc<Mutex<HashMap<IpAddr, BanState>>>;

/// 锁中毒时取回内部数据：单个任务 panic 不应让全局封禁表永久不可用
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn is_banned(bans: &HashMap<IpAddr, BanState>, ip: IpAddr) -> bool {
    bans.get(&ip)
        .and_then(|s| s.banned_until)
        .map(|t| Instant::now() < t)
        .unwrap_or(false)
}

fn record_fail(bans: &mut HashMap<IpAddr, BanState>, ip: IpAddr) {
    let entry = bans.entry(ip).or_insert(BanState {
        fails: 0,
        banned_until: None,
    });
    entry.fails += 1;
    if entry.fails >= MAX_FAILS {
        entry.banned_until = Some(Instant::now() + Duration::from_secs(BAN_SECS));
        entry.fails = 0;
    }
}

fn record_ok(bans: &mut HashMap<IpAddr, BanState>, ip: IpAddr) {
    bans.remove(&ip);
}

/// 启动服务端：绑定后进入 accept 循环
pub async fn run(cfg: ServeConfig) -> Result<(), String> {
    let addr = format!("{}:{}", cfg.bind, cfg.port);
    let lis = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("监听 {addr}: {e}"))?;
    util::ok(&format!("监听 {addr} · 隧道/双协议"));
    let stats = Arc::new(Stats::default());
    serve_on(lis, cfg, stats).await
}

/// 绑定由调用方完成（测试用端口 0），接受循环与 `run` 相同。
/// 收到 Ctrl-C / SIGTERM 时打印退出统计并返回。
pub async fn serve_on(
    listener: TcpListener,
    cfg: ServeConfig,
    stats: Arc<Stats>,
) -> Result<(), String> {
    let cfg = Arc::new(cfg);
    let bans: Bans = Arc::new(Mutex::new(HashMap::new()));
    let mut sigterm = sigterm_stream()?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                util::ok(&stats.summary());
                return Ok(());
            }
            _ = recv_sigterm(&mut sigterm) => {
                util::ok(&stats.summary());
                return Ok(());
            }
            r = listener.accept() => {
                let (sock, peer) = r.map_err(|e| format!("accept: {e}"))?;
                stats.inc_conn();
                let cfg = cfg.clone();
                let bans = bans.clone();
                let stats = stats.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(sock, peer, &cfg, &bans, &stats).await {
                        util::err(&format!("{peer}: {e}"));
                    }
                });
            }
        }
    }
}

/// SIGTERM 流（unix）；非 unix 返回 None，select 分支永不就绪
#[cfg(unix)]
fn sigterm_stream() -> Result<Option<tokio::signal::unix::Signal>, String> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map(Some)
        .map_err(|e| format!("注册 SIGTERM: {e}"))
}

#[cfg(not(unix))]
fn sigterm_stream() -> Result<Option<()>, String> {
    Ok(None)
}

#[cfg(unix)]
async fn recv_sigterm(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn recv_sigterm(_sig: &mut Option<()>) {
    std::future::pending::<()>().await
}

/// 连接处理：封禁检查 → 窥探首字节 → 分流
///
/// 用 `peek` 而非 `read`：加密路 `server_handshake` 需要从魔数开始重新读整段，
/// 若这里把前两字节吃掉，握手会读到错误的偏移。
async fn handle_conn(
    sock: TcpStream,
    peer: SocketAddr,
    cfg: &ServeConfig,
    bans: &Bans,
    stats: &Arc<Stats>,
) -> Result<(), String> {
    if is_banned(&lock(bans), peer.ip()) {
        return Err("IP 已封禁".into());
    }
    let mut head = [0u8; 2];
    peek_at_least(&sock, &mut head, 1).await?;
    let kind = classify(head[0]);
    if kind == Kind::Tunnel {
        peek_at_least(&sock, &mut head, 2).await?;
        if head[1] != MAGIC[1] {
            return Err(format!("魔数第二字节 {:#04x} 错误", head[1]));
        }
    }
    match kind {
        Kind::Tunnel => {
            util::ok(&format!("{peer} 加密隧道"));
            serve_tunnel(sock, peer, cfg, bans, stats).await
        }
        Kind::Socks5 => {
            util::ok(&format!("{peer} SOCKS5"));
            serve_socks5(sock, peer, cfg, bans, stats).await
        }
        Kind::Http => {
            util::ok(&format!("{peer} HTTP"));
            serve_http(sock, peer, cfg, bans, stats).await
        }
        Kind::Drop => Err(format!("首字节 {:#04x} 不识别，关闭", head[0])),
    }
}

/// 窥探至少 `want` 字节且不消费流；对端只发了一部分时短暂等待
async fn peek_at_least(sock: &TcpStream, buf: &mut [u8], want: usize) -> Result<(), String> {
    let fut = async {
        loop {
            let n = sock.peek(buf).await.map_err(|e| format!("读首字节: {e}"))?;
            if n == 0 {
                return Err("连接在发送首字节前关闭".to_string());
            }
            if n >= want {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(FIRST_BYTE_TIMEOUT, fut)
        .await
        .map_err(|_| "等待首字节超时".to_string())?
}

/// 解析目标并连接：DNS 与 TCP 连接各自独立预算，避免慢 DNS 吃光连接时间
async fn connect_target(addr: &TargetAddr) -> Result<TcpStream, String> {
    // 阶段一：解析（域名才需要）
    let (ips, port) = match addr {
        TargetAddr::Ip(sa) => (vec![sa.ip()], sa.port()),
        TargetAddr::Domain(host, port) => {
            let ips = tokio::time::timeout(DNS_TIMEOUT, dns::resolve(host))
                .await
                .map_err(|_| {
                    format!("解析 {host} 超时（{DNS_TIMEOUT:?}），系统 DNS 不可用可设 IRIS_DNS")
                })?
                .map_err(|e| format!("解析 {host}: {e}"))?
                .into_iter()
                .collect::<Vec<_>>();
            (ips, *port)
        }
    };
    // 阶段二：连接（逐 IP 尝试，整体限时）
    let fut = async {
        let mut last = String::new();
        for ip in ips {
            let sa = SocketAddr::new(ip, port);
            match TcpStream::connect(sa).await {
                Ok(s) => return Ok(s),
                Err(e) => last = format!("{sa}: {e}"),
            }
        }
        Err(format!("连接 {addr:?} 全部失败: {last}"))
    };
    tokio::time::timeout(CONNECT_TIMEOUT, fut)
        .await
        .map_err(|_| format!("出站连接超时（{CONNECT_TIMEOUT:?}）: {addr:?}"))?
}

/// 单条流：下行通道 + 用于取消的 stop 发送端（随表项移除而丢弃）
struct Stream {
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// 仅保活；丢弃即通知 pump 退出（`watch::Receiver::changed` 返回 Err）
    _stop: watch::Sender<bool>,
}

type Streams = Arc<Mutex<HashMap<u32, Stream>>>;

/// 加密路：握手 → 帧循环 → 流多路转发
async fn serve_tunnel(
    mut sock: TcpStream,
    peer: SocketAddr,
    cfg: &ServeConfig,
    bans: &Bans,
    stats: &Arc<Stats>,
) -> Result<(), String> {
    let keys = match server_handshake(&mut sock, &cfg.password).await {
        Ok(k) => k,
        Err(e) => {
            record_fail(&mut lock(bans), peer.ip());
            return Err(format!("握手失败: {e}"));
        }
    };
    // 握手成功即认证成功，清零失败计数
    record_ok(&mut lock(bans), peer.ip());

    let (mut rd_half, mut wr_half) = sock.into_split();
    let mut reader = FrameReader::new(keys.c2s); // client→server 方向
    let mut writer = FrameWriter::new(keys.s2c);
    // 写侧经 mpsc 汇聚，避免多任务并发写
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Frame>();
    let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
    let stats_w = stats.clone();

    let mut write_task = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            if let Frame::Data { payload, .. } = &f {
                stats_w.add_tx(payload.len() as u64);
            }
            if writer.write_frame(&mut wr_half, &f).await.is_err() {
                break;
            }
        }
        let _ = wr_half.shutdown().await;
    });

    let result: Result<(), String> = loop {
        let frame = match tokio::time::timeout(TUNNEL_IDLE, reader.read_frame(&mut rd_half)).await {
            Err(_) => break Err("90s 无帧，连接判死".into()),
            // 对端在帧边界上正常关闭：不算错误，不刷 err 行
            Ok(Err(e)) if crate::proto::frame::is_clean_close(&e) => break Ok(()),
            Ok(Err(e)) => break Err(format!("读帧: {e}")),
            Ok(Ok(f)) => f,
        };
        match frame {
            Frame::Open { stream_id, addr } => {
                let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let (stop_tx, stop_rx) = watch::channel(false);
                {
                    let mut map = lock(&streams);
                    if map.len() >= MAX_STREAMS {
                        drop(map);
                        let _ = out_tx.send(Frame::Rst { stream_id });
                        continue;
                    }
                    map.insert(
                        stream_id,
                        Stream {
                            tx: Some(tx),
                            _stop: stop_tx,
                        },
                    );
                }
                // 建连放到独立任务：DNS/连接最长 10s，不能阻塞帧循环（否则 PING 也被拖住）
                spawn_stream(
                    stream_id,
                    addr,
                    rx,
                    out_tx.clone(),
                    streams.clone(),
                    stop_rx,
                    stats.clone(),
                );
            }
            Frame::Data { stream_id, payload } => {
                stats.add_rx(payload.len() as u64);
                let tx = lock(&streams).get(&stream_id).and_then(|s| s.tx.clone());
                match tx {
                    Some(tx) => {
                        if tx.send(payload).is_err() {
                            lock(&streams).remove(&stream_id);
                            let _ = out_tx.send(Frame::Rst { stream_id });
                        }
                    }
                    None => {
                        let _ = out_tx.send(Frame::Rst { stream_id });
                    }
                }
            }
            Frame::Fin { stream_id } => {
                // 半关闭：丢弃上行发送端，让目标读到 EOF；目标→客户端方向继续
                if let Some(s) = lock(&streams).get_mut(&stream_id) {
                    s.tx = None;
                }
            }
            Frame::Rst { stream_id } => {
                // 移除表项即丢弃 stop 发送端，pump 收到通道关闭后退出并关闭目标连接
                lock(&streams).remove(&stream_id);
            }
            Frame::Ping { nonce } => {
                let _ = out_tx.send(Frame::Pong { nonce });
            }
            Frame::Pong { .. } => {}
            Frame::UdpDgram { stream_id, .. } => {
                // M1 不支持 UDP，回 RST
                let _ = out_tx.send(Frame::Rst { stream_id });
            }
        }
    };

    // 隧道已死：清空所有流（丢弃 stop 发送端）→ pump 退出 → out_tx 全部关闭 → 写任务收尾
    lock(&streams).clear();
    drop(out_tx);
    if tokio::time::timeout(Duration::from_secs(5), &mut write_task)
        .await
        .is_err()
    {
        write_task.abort();
    }
    result
}

/// 建连后启动单流双向泵；建连失败回 RST
fn spawn_stream(
    stream_id: u32,
    addr: TargetAddr,
    down_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    out_tx: mpsc::UnboundedSender<Frame>,
    streams: Streams,
    stop_rx: watch::Receiver<bool>,
    _stats: Arc<Stats>,
) {
    tokio::spawn(async move {
        match connect_target(&addr).await {
            Ok(target) => {
                // 建连期间已被 RST：stop 发送端已随表项移除而丢弃
                if stop_rx.has_changed().is_err() {
                    return;
                }
                util::ok(&format!("open#{stream_id} {addr:?}"));
                pump_stream(stream_id, target, down_rx, out_tx, stop_rx).await;
            }
            Err(e) => {
                util::err(&format!("open#{stream_id} {addr:?}: {e}"));
                let _ = out_tx.send(Frame::Rst { stream_id });
            }
        }
        lock(&streams).remove(&stream_id);
    });
}

/// 单流双向泵：目标 socket ↔ 帧通道
async fn pump_stream(
    stream_id: u32,
    target: TcpStream,
    mut down_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    out_tx: mpsc::UnboundedSender<Frame>,
    stop_rx: watch::Receiver<bool>,
) {
    let (mut rd, mut wr) = target.into_split();
    // 上行：目标读 → Data 帧
    let up = {
        let out_tx = out_tx.clone();
        let mut stop = stop_rx.clone();
        async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    r = rd.read(&mut buf) => match r {
                        Ok(0) => {
                            let _ = out_tx.send(Frame::Fin { stream_id });
                            break;
                        }
                        Ok(n) => {
                            if out_tx
                                .send(Frame::Data {
                                    stream_id,
                                    payload: buf[..n].to_vec(),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = out_tx.send(Frame::Rst { stream_id });
                            break;
                        }
                    },
                }
            }
        }
    };
    // 下行：帧通道 → 目标写
    let down = {
        let mut stop = stop_rx;
        async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    c = down_rx.recv() => match c {
                        Some(chunk) => {
                            if wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
            let _ = wr.shutdown().await;
        }
    };
    tokio::join!(up, down);
}

/// 定长比较，避免密码逐字节短路比较泄露时序
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// SOCKS5 应答：VER REP RSV ATYP(IPv4) BND.ADDR BND.PORT
async fn socks5_reply(sock: &mut TcpStream, code: u8) -> Result<(), String> {
    sock.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| format!("写 SOCKS5 应答: {e}"))
}

/// SOCKS5 明文路（仅方法 0x02 用户名密码认证）
async fn serve_socks5(
    mut sock: TcpStream,
    peer: SocketAddr,
    cfg: &ServeConfig,
    bans: &Bans,
    stats: &Arc<Stats>,
) -> Result<(), String> {
    // greeting: VER NMETHODS METHODS...
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5 头: {e}"))?;
    if hdr[0] != 0x05 {
        return Err("SOCKS5 版本错误".into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods)
        .await
        .map_err(|e| format!("SOCKS5 方法: {e}"))?;
    if !methods.contains(&0x02) {
        sock.write_all(&[0x05, 0xFF]).await.ok();
        return Err("客户端未提供用户名密码方法".into());
    }
    sock.write_all(&[0x05, 0x02])
        .await
        .map_err(|e| format!("选认证方法: {e}"))?;

    // 认证子协商：VER(1) ULEN UNAME PLEN PASSWD
    let mut a = [0u8; 2];
    sock.read_exact(&mut a)
        .await
        .map_err(|e| format!("认证头: {e}"))?;
    if a[0] != 0x01 {
        sock.write_all(&[0x01, 0x01]).await.ok();
        return Err("认证版本错误".into());
    }
    let mut uname = vec![0u8; a[1] as usize];
    sock.read_exact(&mut uname)
        .await
        .map_err(|e| format!("用户名: {e}"))?;
    let mut plen = [0u8; 1];
    sock.read_exact(&mut plen)
        .await
        .map_err(|e| format!("密码长度: {e}"))?;
    let mut passwd = vec![0u8; plen[0] as usize];
    sock.read_exact(&mut passwd)
        .await
        .map_err(|e| format!("密码: {e}"))?;
    if !ct_eq(&passwd, cfg.password.as_bytes()) {
        record_fail(&mut lock(bans), peer.ip());
        sock.write_all(&[0x01, 0x01]).await.ok();
        return Err("SOCKS5 密码错误".into());
    }
    record_ok(&mut lock(bans), peer.ip());
    sock.write_all(&[0x01, 0x00])
        .await
        .map_err(|e| format!("认证成功应答: {e}"))?;

    // 请求：VER CMD RSV ATYP ADDR...
    let mut req = [0u8; 4];
    sock.read_exact(&mut req)
        .await
        .map_err(|e| format!("请求头: {e}"))?;
    if req[0] != 0x05 {
        return Err("SOCKS5 请求版本错误".into());
    }
    if req[1] != 0x01 {
        socks5_reply(&mut sock, 0x07).await.ok();
        return Err("仅支持 CONNECT".into());
    }
    let mut addr_buf = Vec::with_capacity(262);
    addr_buf.push(req[3]);
    match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b)
                .await
                .map_err(|e| format!("读 IPv4: {e}"))?;
            addr_buf.extend_from_slice(&b);
        }
        0x04 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b)
                .await
                .map_err(|e| format!("读 IPv6: {e}"))?;
            addr_buf.extend_from_slice(&b);
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l)
                .await
                .map_err(|e| format!("读域名长度: {e}"))?;
            addr_buf.push(l[0]);
            let mut b = vec![0u8; l[0] as usize + 2];
            sock.read_exact(&mut b)
                .await
                .map_err(|e| format!("读域名: {e}"))?;
            addr_buf.extend_from_slice(&b);
        }
        other => {
            socks5_reply(&mut sock, 0x08).await.ok();
            return Err(format!("ATYP {other:#04x} 不支持"));
        }
    }
    let (target, _) = TargetAddr::decode(&addr_buf)?;
    let target_stream = match connect_target(&target).await {
        Ok(s) => s,
        Err(e) => {
            socks5_reply(&mut sock, 0x04).await.ok();
            return Err(e);
        }
    };
    util::ok(&format!("{peer} -> {target:?}"));
    socks5_reply(&mut sock, 0x00).await?;
    relay(sock, target_stream, stats).await
}

/// HTTP CONNECT 明文路（Proxy-Authorization: Basic）
async fn serve_http(
    mut sock: TcpStream,
    peer: SocketAddr,
    cfg: &ServeConfig,
    bans: &Bans,
    stats: &Arc<Stats>,
) -> Result<(), String> {
    // 逐字节读到 CRLFCRLF，避免多读客户端紧随其后的 TLS ClientHello
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_HTTP_HEAD {
            let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.ok();
            return Err("HTTP 头超限".into());
        }
        sock.read_exact(&mut byte)
            .await
            .map_err(|e| format!("读 HTTP 头: {e}"))?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let mut auth: Option<String> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("proxy-authorization") {
                auth = Some(value.trim().to_string());
            }
        }
    }

    if method != "CONNECT" {
        let resp = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n仅支持 CONNECT\r\n";
        sock.write_all(resp.as_bytes()).await.ok();
        return Err(format!("非 CONNECT 方法 {method}"));
    }

    // Basic 认证：任意用户名，密码须匹配
    let authed = auth
        .as_deref()
        .and_then(|v| {
            let (scheme, b64) = v.split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()?;
            let pair = String::from_utf8(raw).ok()?;
            let (_, p) = pair.split_once(':')?;
            Some(ct_eq(p.as_bytes(), cfg.password.as_bytes()))
        })
        .unwrap_or(false);
    if !authed {
        record_fail(&mut lock(bans), peer.ip());
        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"iris\"\r\nConnection: close\r\n\r\n";
        sock.write_all(resp.as_bytes()).await.ok();
        return Err("HTTP 认证失败".into());
    }
    record_ok(&mut lock(bans), peer.ip());

    // target 形如 host:port（IPv6 方括号形式 [::1]:80）
    let Some((host, port)) = split_host_port(target) else {
        let resp = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n目标格式非法\r\n";
        sock.write_all(resp.as_bytes()).await.ok();
        return Err(format!("目标非法 {target}"));
    };
    // 入口层兜底：超长/空 Host 直接拒绝，绝不让 TargetAddr::encode 的 panic 逃逸
    if let Err(e) = check_target_host(&host) {
        let resp = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n目标主机非法\r\n";
        sock.write_all(resp.as_bytes()).await.ok();
        return Err(e);
    }
    let addr = match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host, port),
    };
    let target_stream = match connect_target(&addr).await {
        Ok(s) => s,
        Err(e) => {
            let resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.ok();
            return Err(e);
        }
    };
    util::ok(&format!("{peer} -> {addr:?}"));
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| format!("写 200: {e}"))?;
    relay(sock, target_stream, stats).await
}

/// 拆 host:port，支持 [v6]:port
fn split_host_port(target: &str) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = target.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

/// HTTP 目标主机校验：非空且不超过 255 字节
fn check_target_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("目标主机为空".into());
    }
    if host.len() > MAX_HOST_LEN {
        return Err(format!(
            "目标主机 {} 字节超过上限 {MAX_HOST_LEN}",
            host.len()
        ));
    }
    Ok(())
}

/// 双向中继：a=客户端，b=目标；up=a→b 计入 rx，down=b→a 计入 tx
async fn relay(a: TcpStream, b: TcpStream, stats: &Arc<Stats>) -> Result<(), String> {
    let (mut ar, aw) = a.into_split();
    let (mut br, bw) = b.into_split();
    let stats_up = stats.clone();
    let stats_down = stats.clone();
    let up = async move {
        let mut w = Counting { inner: bw, n: 0 };
        let _ = tokio::io::copy(&mut ar, &mut w).await;
        stats_up.add_rx(w.n);
        let _ = w.inner.shutdown().await;
    };
    let down = async move {
        let mut w = Counting { inner: aw, n: 0 };
        let _ = tokio::io::copy(&mut br, &mut w).await;
        stats_down.add_tx(w.n);
        let _ = w.inner.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

/// 统计已写出字节的写端
///
/// `tokio::io::copy` 出错时不返回已传字节数，客户端先关连接时下行业务
/// 会整段丢失；这里在写端逐段累计，copy 成功或失败都能拿到真实字节数。
struct Counting<W: tokio::io::AsyncWrite + Unpin> {
    inner: W,
    n: u64,
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counting<W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(m)) => {
                this.n += m as u64;
                std::task::Poll::Ready(Ok(m))
            }
            other => other,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 计数写端：对端中途关闭导致 copy 报错时，已写字节必须保留
    #[tokio::test]
    async fn counting_writer_keeps_bytes_on_copy_error() {
        use tokio::io::AsyncReadExt;
        let (sink, mut guard) = tokio::io::duplex(64);
        let mut cw = Counting { inner: sink, n: 0 };
        let h = tokio::spawn(async move {
            let mut src = tokio::io::repeat(b'a').take(1000);
            let r = tokio::io::copy(&mut src, &mut cw).await;
            (r.is_err(), cw.n)
        });
        // 读走一部分再丢掉对端，制造写错误
        let mut got = 0usize;
        let mut buf = [0u8; 100];
        while got < 100 {
            let n = guard.read(&mut buf[got..]).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        drop(guard);
        let (failed, n) = h.await.unwrap();
        assert!(failed, "对端已关闭，copy 应报错");
        assert!(n >= 100, "已写字节必须保留，实际: {n}");
    }

    #[test]
    fn classify_first_byte() {
        assert_eq!(classify(0x49), Kind::Tunnel); // 'I' of IR
        assert_eq!(classify(0x05), Kind::Socks5);
        for b in *b"CGPHOTDEUL" {
            assert_eq!(classify(b), Kind::Http, "HTTP 方法首字母 {b}");
        }
        assert_eq!(classify(0x16), Kind::Drop); // TLS ClientHello
        assert_eq!(classify(0x00), Kind::Drop);
    }

    #[test]
    fn ban_after_5_failures_for_60s() {
        let mut bans = HashMap::new();
        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        for _ in 0..4 {
            record_fail(&mut bans, ip);
            assert!(!is_banned(&bans, ip), "第 1-4 次失败不封");
        }
        record_fail(&mut bans, ip);
        assert!(is_banned(&bans, ip), "第 5 次失败必须封");
        // 成功后清零
        let mut bans2 = HashMap::new();
        for _ in 0..3 {
            record_fail(&mut bans2, ip);
        }
        record_ok(&mut bans2, ip);
        for _ in 0..4 {
            record_fail(&mut bans2, ip);
        }
        assert!(!is_banned(&bans2, ip), "成功认证后计数清零");
    }

    /// 封禁到期必须放行（防止 `banned_until` 比较方向写反）
    #[test]
    fn ban_expires_after_window() {
        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        let mut bans = HashMap::new();
        bans.insert(
            ip,
            BanState {
                fails: 0,
                banned_until: Some(Instant::now() - Duration::from_secs(1)),
            },
        );
        assert!(!is_banned(&bans, ip), "封禁到期后应放行");
        bans.insert(
            ip,
            BanState {
                fails: 0,
                banned_until: Some(Instant::now() + Duration::from_secs(60)),
            },
        );
        assert!(is_banned(&bans, ip), "封禁期内应拒绝");
    }

    #[test]
    fn split_host_port_forms() {
        assert_eq!(
            split_host_port("example.com:443"),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:8080"),
            Some(("2001:db8::1".to_string(), 8080))
        );
        assert_eq!(split_host_port("example.com"), None);
        assert_eq!(split_host_port("example.com:bad"), None);
        // 空主机能拆出来，但会被入口校验拒绝
        assert_eq!(split_host_port(":443"), Some((String::new(), 443)));
    }

    /// Task 4 遗留：不可信 Host 超 255B 必须在入口层拒绝，不能走到 encode panic
    #[test]
    fn host_len_guard_rejects_oversize() {
        assert!(check_target_host("a.com").is_ok());
        assert!(check_target_host(&"a".repeat(MAX_HOST_LEN)).is_ok());
        assert!(check_target_host(&"a".repeat(MAX_HOST_LEN + 1)).is_err());
        assert!(check_target_host("").is_err());
    }

    #[test]
    fn ct_eq_compares_full_length() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    /// 起一个 loopback echo 服务，返回地址
    async fn start_echo() -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = match lis.accept().await {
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

    /// 起 iris 服务端（随机端口），返回监听地址
    async fn start_iris(password: &str) -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let cfg = ServeConfig {
            bind: "127.0.0.1".into(),
            port: addr.port(),
            password: password.into(),
        };
        tokio::spawn(async move {
            let _ = serve_on(lis, cfg, Arc::new(Stats::default())).await;
        });
        addr
    }

    /// 加密路真实往返：握手 → Open/Data → 目标回显 → Data 帧回来
    #[tokio::test]
    async fn tunnel_roundtrip_echo() {
        use crate::proto::handshake::client_handshake;
        let echo = start_echo().await;
        let iris = start_iris("pw").await;

        let mut sock = TcpStream::connect(iris).await.unwrap();
        let keys = client_handshake(&mut sock, "pw").await.unwrap();
        let (mut rd, mut wr) = sock.into_split();
        let mut writer = FrameWriter::new(keys.c2s);
        let mut reader = FrameReader::new(keys.s2c);

        writer
            .write_frame(
                &mut wr,
                &Frame::Open {
                    stream_id: 1,
                    addr: TargetAddr::Ip(echo),
                },
            )
            .await
            .unwrap();
        writer
            .write_frame(
                &mut wr,
                &Frame::Data {
                    stream_id: 1,
                    payload: b"tunnel-echo".to_vec(),
                },
            )
            .await
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match reader.read_frame(&mut rd).await.unwrap() {
                    Frame::Data {
                        stream_id: 1,
                        payload,
                    } => return payload,
                    Frame::Ping { nonce } => {
                        writer
                            .write_frame(&mut wr, &Frame::Pong { nonce })
                            .await
                            .unwrap();
                    }
                    other => panic!("意外帧 {other:?}"),
                }
            }
        })
        .await
        .expect("5s 内应收到回显 Data");
        assert_eq!(got, b"tunnel-echo");
    }

    /// 错误密码必须握手失败
    #[tokio::test]
    async fn tunnel_wrong_password_rejected() {
        use crate::proto::handshake::client_handshake;
        let iris = start_iris("right").await;
        let mut sock = TcpStream::connect(iris).await.unwrap();
        let r = client_handshake(&mut sock, "wrong").await;
        assert!(r.is_err(), "错误密码必须握手失败");
    }

    /// 退出统计：summary 格式正确，连接与字节计数递增
    #[tokio::test]
    async fn stats_count_connections_and_bytes() {
        use crate::proto::handshake::client_handshake;
        let echo = start_echo().await;
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let cfg = ServeConfig {
            bind: "127.0.0.1".into(),
            port: addr.port(),
            password: "pw".into(),
        };
        let stats = Arc::new(Stats::default());
        let stats_srv = stats.clone();
        tokio::spawn(async move {
            let _ = serve_on(lis, cfg, stats_srv).await;
        });

        let mut sock = TcpStream::connect(addr).await.unwrap();
        let keys = client_handshake(&mut sock, "pw").await.unwrap();
        let (mut rd, mut wr) = sock.into_split();
        let mut writer = FrameWriter::new(keys.c2s);
        let mut reader = FrameReader::new(keys.s2c);
        writer
            .write_frame(
                &mut wr,
                &Frame::Open {
                    stream_id: 1,
                    addr: TargetAddr::Ip(echo),
                },
            )
            .await
            .unwrap();
        writer
            .write_frame(
                &mut wr,
                &Frame::Data {
                    stream_id: 1,
                    payload: b"stats-payload".to_vec(),
                },
            )
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match reader.read_frame(&mut rd).await.unwrap() {
                    Frame::Data {
                        stream_id: 1,
                        payload,
                    } => return payload,
                    Frame::Ping { nonce } => {
                        writer
                            .write_frame(&mut wr, &Frame::Pong { nonce })
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("应收到回显");

        // 给服务端一点时间更新计数
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            stats.conns.load(Ordering::Relaxed) >= 1,
            "应至少记录 1 条连接"
        );
        assert!(
            stats.rx_bytes.load(Ordering::Relaxed) >= 13,
            "应记录客户端发来的字节"
        );
        assert!(
            stats.tx_bytes.load(Ordering::Relaxed) >= 13,
            "应记录发给客户端的字节"
        );
        let s = stats.summary();
        assert!(s.contains("退出 共"), "summary 应含退出统计: {s}");
        assert!(s.contains("连接"), "summary 应含连接: {s}");
        assert!(s.contains("收"), "summary 应含收: {s}");
        assert!(s.contains("发"), "summary 应含发: {s}");
    }
}
