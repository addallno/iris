//! AEAD 帧层：每帧独立加密，明文上限 1 MiB，nonce 每方向 8B 递增。

use crate::proto::addr::TargetAddr;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 帧明文上限 1 MiB
pub const MAX_FRAME: usize = 1 << 20;
/// 密文额外长度（Poly1305 tag）
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    Open {
        stream_id: u32,
        addr: TargetAddr,
    },
    Data {
        stream_id: u32,
        payload: Vec<u8>,
    },
    Fin {
        stream_id: u32,
    },
    Rst {
        stream_id: u32,
    },
    UdpDgram {
        stream_id: u32,
        addr: TargetAddr,
        payload: Vec<u8>,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
}

const T_OPEN: u8 = 0x01;
const T_DATA: u8 = 0x02;
const T_FIN: u8 = 0x03;
const T_RST: u8 = 0x04;
const T_UDP: u8 = 0x05;
const T_PING: u8 = 0x06;
const T_PONG: u8 = 0x07;

/// 写方向：nonce 递增
pub struct FrameWriter {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

/// 读方向
pub struct FrameReader {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

fn nonce_of(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    *Nonce::from_slice(&n)
}

impl Frame {
    /// 序列化明文：type ‖ stream_id ‖ payload
    fn to_plaintext(&self) -> Vec<u8> {
        match self {
            Frame::Open { stream_id, addr } => {
                let mut out = vec![T_OPEN];
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&addr.encode());
                out
            }
            Frame::Data { stream_id, payload } => {
                let mut out = Vec::with_capacity(5 + payload.len());
                out.push(T_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            Frame::Fin { stream_id } => {
                let mut out = vec![T_FIN];
                out.extend_from_slice(&stream_id.to_be_bytes());
                out
            }
            Frame::Rst { stream_id } => {
                let mut out = vec![T_RST];
                out.extend_from_slice(&stream_id.to_be_bytes());
                out
            }
            Frame::UdpDgram {
                stream_id,
                addr,
                payload,
            } => {
                let mut out = vec![T_UDP];
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&addr.encode());
                out.extend_from_slice(payload);
                out
            }
            Frame::Ping { nonce } | Frame::Pong { nonce } => {
                let ty = if matches!(self, Frame::Ping { .. }) {
                    T_PING
                } else {
                    T_PONG
                };
                let mut out = vec![ty, 0, 0, 0, 0];
                out.extend_from_slice(&nonce.to_be_bytes());
                out
            }
        }
    }

    /// 从明文解析
    fn from_plaintext(buf: &[u8]) -> Result<Frame, String> {
        let ty = *buf.first().ok_or("空帧")?;
        let sid = match buf.get(1..5) {
            Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            None => return Err("帧头截断".into()),
        };
        let payload = &buf[5..];
        match ty {
            T_OPEN => {
                let (addr, _) = TargetAddr::decode(payload)?;
                Ok(Frame::Open {
                    stream_id: sid,
                    addr,
                })
            }
            T_DATA => Ok(Frame::Data {
                stream_id: sid,
                payload: payload.to_vec(),
            }),
            T_FIN => Ok(Frame::Fin { stream_id: sid }),
            T_RST => Ok(Frame::Rst { stream_id: sid }),
            T_UDP => {
                let (addr, used) = TargetAddr::decode(payload)?;
                Ok(Frame::UdpDgram {
                    stream_id: sid,
                    addr,
                    payload: payload[used..].to_vec(),
                })
            }
            T_PING => {
                let b = payload.get(..8).ok_or("PING 截断")?;
                Ok(Frame::Ping {
                    nonce: u64::from_be_bytes(b.try_into().unwrap()),
                })
            }
            T_PONG => {
                let b = payload.get(..8).ok_or("PONG 截断")?;
                Ok(Frame::Pong {
                    nonce: u64::from_be_bytes(b.try_into().unwrap()),
                })
            }
            other => Err(format!("未知帧类型 {other:#04x}")),
        }
    }
}

impl FrameWriter {
    pub fn new(send_key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&send_key)),
            counter: 0,
        }
    }

    /// 写一帧：len(u32 BE, 密文长) ‖ 密文
    pub async fn write_frame<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        frame: &Frame,
    ) -> std::io::Result<()> {
        let pt = frame.to_plaintext();
        if pt.len() > MAX_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("帧超限 {} > {MAX_FRAME}", pt.len()),
            ));
        }
        let nonce = nonce_of(self.counter);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: &pt, aad: b"" })
            .map_err(|_| std::io::Error::other("AEAD 加密失败"))?;
        self.counter += 1;
        w.write_all(&(ct.len() as u32).to_be_bytes()).await?;
        w.write_all(&ct).await?;
        w.flush().await
    }
}

impl FrameReader {
    pub fn new(recv_key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&recv_key)),
            counter: 0,
        }
    }

    /// 读一帧；密文超限或解密失败返回错误
    pub async fn read_frame<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> std::io::Result<Frame> {
        let mut len_buf = [0u8; 4];
        // 先读首字节：0 字节表示对端在帧边界上正常关闭（不是错误），
        // 与「半截帧」（真异常）区分开 —— 后者 read_exact 会报 early eof。
        let n = r.read(&mut len_buf[..1]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                CLEAN_EOF,
            ));
        }
        r.read_exact(&mut len_buf[1..]).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(TAG_LEN..=MAX_FRAME + TAG_LEN).contains(&len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("帧长非法 {len}"),
            ));
        }
        let mut ct = vec![0u8; len];
        r.read_exact(&mut ct).await?;
        let nonce = nonce_of(self.counter);
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: &ct, aad: b"" })
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "AEAD 解密失败"))?;
        self.counter += 1;
        Frame::from_plaintext(&pt)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

/// 对端在帧边界上干净关闭时的错误文案（与 `early eof` 区分）。
pub const CLEAN_EOF: &str = "连接关闭";

/// 是否为「对端正常关闭连接」——不应按错误上报。
pub fn is_clean_close(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::UnexpectedEof && e.to_string().contains(CLEAN_EOF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_all_frame_types() {
        let key = [7u8; 32];
        let (mut client, mut server) = duplex(1 << 20);
        let mut writer = FrameWriter::new(key);
        let mut reader = FrameReader::new(key);

        let cases = vec![
            Frame::Open {
                stream_id: 1,
                addr: TargetAddr::Domain("a.com".into(), 443),
            },
            Frame::Data {
                stream_id: 1,
                payload: b"hello".to_vec(),
            },
            Frame::Fin { stream_id: 1 },
            Frame::Rst { stream_id: 3 },
            Frame::UdpDgram {
                stream_id: 5,
                addr: TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
                payload: b"q".to_vec(),
            },
            Frame::Ping { nonce: 42 },
            Frame::Pong { nonce: 42 },
        ];
        for f in &cases {
            writer.write_frame(&mut client, f).await.unwrap();
        }
        for expected in &cases {
            let got = reader.read_frame(&mut server).await.unwrap();
            assert_eq!(&got, expected);
        }
    }

    #[tokio::test]
    async fn wrong_key_rejected() {
        let (mut client, mut server) = duplex(1024);
        let mut writer = FrameWriter::new([7u8; 32]);
        writer
            .write_frame(
                &mut client,
                &Frame::Data {
                    stream_id: 1,
                    payload: b"x".to_vec(),
                },
            )
            .await
            .unwrap();
        drop(client);
        let mut reader = FrameReader::new([0u8; 32]);
        assert!(
            reader.read_frame(&mut server).await.is_err(),
            "错误 key 解密必须失败"
        );
    }

    #[tokio::test]
    async fn oversized_frame_rejected_on_write() {
        let (mut client, _server) = duplex(MAX_FRAME + 64);
        let mut writer = FrameWriter::new([7u8; 32]);
        let big = vec![0u8; MAX_FRAME + 1];
        let err = writer
            .write_frame(
                &mut client,
                &Frame::Data {
                    stream_id: 1,
                    payload: big,
                },
            )
            .await;
        assert!(err.is_err(), "超限帧必须拒绝");
    }

    #[tokio::test]
    async fn bad_len_rejected_on_read() {
        let (mut client, mut server) = duplex(64);
        client.write_all(&5u32.to_be_bytes()).await.unwrap();
        drop(client);
        let mut reader = FrameReader::new([9u8; 32]);
        assert!(reader.read_frame(&mut server).await.is_err());
    }

    #[test]
    fn plaintext_roundtrip_is_symmetric() {
        let f = Frame::Data {
            stream_id: 9,
            payload: b"abc".to_vec(),
        };
        let pt = f.to_plaintext();
        assert_eq!(Frame::from_plaintext(&pt).unwrap(), f);
    }
}
