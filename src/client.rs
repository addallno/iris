//! client Tunnel：单连接多路复用，PING 心跳，断线指数退避重连。

use crate::proto::addr::TargetAddr;
use crate::proto::frame::{Frame, FrameReader, FrameWriter};
use crate::proto::handshake::{client_handshake, SessionKeys};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// PING 间隔
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// 重连退避上限
const MAX_BACKOFF_SECS: u64 = 60;

pub struct Tunnel {
    inner: Arc<Inner>,
}

struct Inner {
    /// 重连目标（connect 时记录）
    server: String,
    /// 当前连接的写通道（重连时替换）
    out_tx: Mutex<Option<mpsc::UnboundedSender<Frame>>>,
    /// stream_id → 下行数据通道
    streams: Mutex<HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>>,
    /// 奇数 stream_id 计数器（1,3,5…）
    next_id: AtomicU32,
    /// 连接世代号：重连一次 +1，旧读写任务据此退出
    generation: AtomicU32,
}

/// 双向流句柄（Interfaces 中的公开名）
pub struct OwnedTunnelStream {
    id: u32,
    inner: Arc<Inner>,
    down_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    closed: bool,
}

/// 计划正文使用的别名，与 `OwnedTunnelStream` 是同一类型。
/// lib 对外兼容用；bin 私有模块内无引用，故仅此别名局部豁免。
#[allow(dead_code)]
pub type TunnelStream = OwnedTunnelStream;

/// 连接服务端并进入读写循环（后台任务）
pub async fn connect(server: &str, password: &str) -> Result<Arc<Tunnel>, String> {
    let sock = TcpStream::connect(server)
        .await
        .map_err(|e| format!("连接 {server}: {e}"))?;
    let inner = Arc::new(Inner {
        server: server.to_string(),
        out_tx: Mutex::new(None),
        streams: Mutex::new(HashMap::new()),
        next_id: AtomicU32::new(1),
        // 首连接世代为 1，与 spawn_loops 入参一致；断线时才能进入重连
        generation: AtomicU32::new(1),
    });
    let tunnel = Tunnel {
        inner: inner.clone(),
    };
    // 首次连接：同步握手，失败直接报错
    let (sock, keys) = handshake(sock, password).await?;
    spawn_loops(inner, sock, keys, password.to_string(), 1);
    Ok(Arc::new(tunnel))
}

/// 握手并拆分
async fn handshake(sock: TcpStream, password: &str) -> Result<(TcpStream, SessionKeys), String> {
    let mut sock = sock;
    let keys = client_handshake(&mut sock, password).await?;
    Ok((sock, keys))
}

/// 启动读/写/心跳/重连监督任务
fn spawn_loops(
    inner: Arc<Inner>,
    sock: TcpStream,
    keys: SessionKeys,
    password: String,
    generation: u32,
) {
    let (rd, wr) = sock.into_split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Frame>();
    *inner.out_tx.lock().unwrap() = Some(out_tx);

    // 写任务：所有出站帧经 mpsc 汇聚，保证同一 AEAD nonce 序列
    let mut writer = FrameWriter::new(keys.c2s);
    tokio::spawn(async move {
        let mut wr = wr;
        while let Some(f) = out_rx.recv().await {
            if writer.write_frame(&mut wr, &f).await.is_err() {
                break;
            }
        }
    });

    // 心跳任务：独立发 Ping，绝不参与读帧的 select!。
    // 原实现把 read_frame 与 ping.tick() 放进同一 select!：ping 胜出时读帧 future 被取消，
    // 但它可能已读走长度前缀或部分密文；下一轮 read_frame 会从帧中间重新解释 →
    // 帧长非法/解密失败 → 误判断线重连。独立任务后读帧 future 结构上不可取消。
    let ping_inner = inner.clone();
    tokio::spawn(async move {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ping.tick().await;
            // 新世代已拉起自己的心跳任务，本世代退出
            if ping_inner.generation.load(Ordering::Relaxed) != generation {
                break;
            }
            // 断线重连中无写通道：跳过本轮，不退出（重连后由新世代接手）
            let Some(tx) = ping_inner.out() else { continue };
            if tx.send(Frame::Ping { nonce: 0 }).is_err() {
                break;
            }
        }
    });

    // 读任务 + 断线后重连：read_frame 独占 await，任何时刻只有一个读帧 future 且不被中途丢弃
    let rd_inner = inner.clone();
    tokio::spawn(async move {
        let mut reader = FrameReader::new(keys.s2c);
        let mut rd = rd;
        let result: Result<(), String> = loop {
            match reader.read_frame(&mut rd).await {
                Ok(f) => {
                    if !dispatch(&rd_inner, f) {
                        break Ok(());
                    }
                }
                // 对端正常关闭：不算断线错误，避免刷 err
                Err(e) if crate::proto::frame::is_clean_close(&e) => break Ok(()),
                Err(e) => break Err(format!("读帧: {e}")),
            }
        };
        // 断线：清空所有流（下行发送端随之丢弃，读端得到 EOF）
        rd_inner.streams.lock().unwrap().clear();
        *rd_inner.out_tx.lock().unwrap() = None;
        if let Err(e) = result {
            eprintln!("  err 隧道断开: {e}");
        }
        // 仅当前世代负责重连，避免旧任务重复拉起
        if rd_inner.generation.load(Ordering::Relaxed) == generation {
            reconnect(rd_inner, password, generation + 1).await;
        }
    });
}

/// 分发帧；返回 false 表示应退出
fn dispatch(inner: &Arc<Inner>, frame: Frame) -> bool {
    match frame {
        Frame::Data { stream_id, payload } => {
            let tx = inner.streams.lock().unwrap().get(&stream_id).cloned();
            if let Some(tx) = tx {
                let _ = tx.send(payload);
            } else if let Some(t) = inner.out_tx.lock().unwrap().clone() {
                // 未知流：回 RST
                let _ = t.send(Frame::Rst { stream_id });
            }
            true
        }
        Frame::Fin { stream_id } | Frame::Rst { stream_id } => {
            inner.streams.lock().unwrap().remove(&stream_id);
            true
        }
        Frame::Ping { nonce } => {
            if let Some(t) = inner.out_tx.lock().unwrap().clone() {
                let _ = t.send(Frame::Pong { nonce });
            }
            true
        }
        Frame::Pong { .. } => true,
        // 服务端不发 Open；UDP 为 M3 内容
        Frame::Open { .. } | Frame::UdpDgram { .. } => true,
    }
}

/// 指数退避重连（1→2→4…→60s），成功后换代继续
async fn reconnect(inner: Arc<Inner>, password: String, generation: u32) {
    let server = inner.server.clone();
    let mut backoff = 1u64;
    loop {
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        match TcpStream::connect(&server).await {
            Ok(sock) => match handshake(sock, &password).await {
                Ok((sock, keys)) => {
                    inner.generation.store(generation, Ordering::Relaxed);
                    eprintln!("  ok 隧道已重连 {server}");
                    spawn_loops(inner.clone(), sock, keys, password, generation);
                    return;
                }
                Err(e) => eprintln!("  err 重连握手失败: {e}"),
            },
            Err(e) => eprintln!("  err 重连 {server} 失败: {e}"),
        }
        backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
    }
}

impl Inner {
    /// 取当前写通道
    fn out(&self) -> Option<mpsc::UnboundedSender<Frame>> {
        self.out_tx.lock().unwrap().clone()
    }
}

impl Tunnel {
    /// 打开一条流（奇数 stream_id），发 Open 帧
    pub async fn open_stream(&self, addr: TargetAddr) -> Result<OwnedTunnelStream, String> {
        let id = self.inner.next_id.fetch_add(2, Ordering::Relaxed);
        let port = addr.port();
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.inner.streams.lock().unwrap().insert(id, tx);
        let out = match self.inner.out() {
            Some(t) => t,
            None => {
                self.inner.streams.lock().unwrap().remove(&id);
                return Err(format!("隧道未连接（目标端口 {port}）"));
            }
        };
        if out
            .send(Frame::Open {
                stream_id: id,
                addr,
            })
            .is_err()
        {
            self.inner.streams.lock().unwrap().remove(&id);
            return Err(format!("写通道关闭（目标端口 {port}）"));
        }
        Ok(OwnedTunnelStream {
            id,
            inner: self.inner.clone(),
            down_rx: rx,
            read_buf: Vec::new(),
            read_pos: 0,
            closed: false,
        })
    }

    /// 关联函数写法，等价于自由函数 `connect`
    pub async fn connect(server: &str, password: &str) -> Result<Arc<Tunnel>, String> {
        crate::client::connect(server, password).await
    }
}

impl AsyncRead for OwnedTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // 先吐内部缓冲
        if self.read_pos < self.read_buf.len() {
            let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.down_rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = std::cmp::min(buf.remaining(), chunk.len());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk[n..].to_vec();
                    self.read_pos = 0;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // 流关闭 → EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for OwnedTunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(std::io::Error::other("流已关闭")));
        }
        let out = match self.inner.out() {
            Some(t) => t,
            None => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "隧道断开",
                )))
            }
        };
        // 单帧明文上限 = MAX_FRAME，Data 头占 5B
        const CHUNK: usize = crate::proto::frame::MAX_FRAME - 5;
        let mut sent = 0;
        while sent < buf.len() {
            let end = std::cmp::min(sent + CHUNK, buf.len());
            if out
                .send(Frame::Data {
                    stream_id: self.id,
                    payload: buf[sent..end].to_vec(),
                })
                .is_err()
            {
                if sent == 0 {
                    return Poll::Ready(Err(std::io::Error::other("写通道关闭")));
                }
                break;
            }
            sent = end;
        }
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.closed {
            self.closed = true;
            if let Some(t) = self.inner.out() {
                let _ = t.send(Frame::Fin { stream_id: self.id });
            }
            // 半关闭：仅关闭写侧、发 Fin；不移除流表，对端仍可回传 Data。
            // 流表项保留到收到对端 Fin/Rst（dispatch 中 remove）→ 下行通道关闭 → 读端 EOF。
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for OwnedTunnelStream {
    fn drop(&mut self) {
        if !self.closed {
            if let Some(t) = self.inner.out() {
                let _ = t.send(Frame::Fin { stream_id: self.id });
            }
            // 同 poll_shutdown：发 Fin 但不移除流表，避免截断对端半关闭回传
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::addr::TargetAddr;
    use crate::server::{serve_on, ServeConfig};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 奇数流号计数器按 1,3,5… 递增
    #[test]
    fn stream_ids_are_odd_and_increment() {
        let counter = std::sync::atomic::AtomicU32::new(1);
        let a = counter.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        let b = counter.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(a, 1);
        assert_eq!(b, 3);
        assert_eq!(a % 2, 1);
        assert_eq!(b % 2, 1);
    }

    /// 连不上的服务端必须报错
    #[tokio::test]
    async fn connect_refuses_unreachable_server() {
        let r = connect("127.0.0.1:1", "pw").await;
        assert!(r.is_err(), "连不上必须报错");
    }

    /// 起一个回显 TCP 服务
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

    /// 后端服务：读到 EOF（client 半关闭）后才回响应，随后关闭
    async fn start_reply_on_eof() -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = lis.accept().await {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = s.write_all(b"reply-after-fin").await;
                let _ = s.shutdown().await;
            }
        });
        addr
    }

    /// 起一个真实 iris 服务端（端口 0 由内核分配）
    async fn start_iris(password: &str) -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let cfg = ServeConfig {
            bind: "127.0.0.1".into(),
            port: addr.port(),
            password: password.into(),
        };
        tokio::spawn(async move {
            let _ = serve_on(
                lis,
                cfg,
                std::sync::Arc::new(crate::server::Stats::default()),
            )
            .await;
        });
        addr
    }

    /// 真实端到端：两路流同时回显，验证多路复用与奇数流号
    #[tokio::test]
    async fn two_streams_roundtrip_independently() {
        let echo = start_echo().await;
        let iris = start_iris("pw").await;
        let t = connect(&format!("127.0.0.1:{}", iris.port()), "pw")
            .await
            .expect("握手应成功");

        let mut a = t
            .open_stream(TargetAddr::Ip(echo))
            .await
            .expect("第一条流应打开");
        let mut b = t
            .open_stream(TargetAddr::Ip(echo))
            .await
            .expect("第二条流应打开");
        assert_eq!(a.id, 1);
        assert_eq!(b.id, 3);

        a.write_all(b"hello-a").await.unwrap();
        b.write_all(b"hello-b").await.unwrap();
        let mut buf = [0u8; 7];
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-a");
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-b");
    }

    /// 半关闭回传：client 写请求后 shutdown（发 Fin），仍须读到 server 回传的响应
    #[tokio::test]
    async fn shutdown_then_read_half_closed_response() {
        let backend = start_reply_on_eof().await;
        let iris = start_iris("pw").await;
        let t = connect(&format!("127.0.0.1:{}", iris.port()), "pw")
            .await
            .expect("握手应成功");
        let mut s = t
            .open_stream(TargetAddr::Ip(backend))
            .await
            .expect("流应打开");
        s.write_all(b"req").await.unwrap();
        s.shutdown().await.unwrap(); // 发 Fin，写侧关闭；读侧保持
        let mut buf = [0u8; 15];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .expect("shutdown 后必须仍能读到半关闭回传，不得超时/截断")
            .unwrap();
        assert_eq!(&buf, b"reply-after-fin");
    }

    /// 错误密码必须在握手阶段被拒绝
    #[tokio::test]
    async fn connect_rejects_wrong_password() {
        let iris = start_iris("right").await;
        let r = connect(&format!("127.0.0.1:{}", iris.port()), "wrong").await;
        assert!(r.is_err(), "错误密码必须握手失败");
    }

    /// 隧道未连接时建流失败，且不能留下悬挂的流表项
    #[tokio::test]
    async fn open_stream_without_tunnel_leaves_no_stale_entry() {
        let inner = Arc::new(Inner {
            server: String::new(),
            out_tx: Mutex::new(None),
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            generation: AtomicU32::new(1),
        });
        let t = Tunnel {
            inner: inner.clone(),
        };
        assert!(t
            .open_stream(TargetAddr::Domain("a.com".into(), 80))
            .await
            .is_err());
        assert!(inner.streams.lock().unwrap().is_empty());
    }
}
