//! 握手：PSK 认证（AAD 绑定临时公钥防重放替换）+ X25519 会话密钥。
//! 等价 Noise NNpsk0 的简化版，纯 rustcrypto 实现。

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

/// 魔数 "IR"
pub const MAGIC: [u8; 2] = [0x49, 0x52];
/// 时间戳允许偏差（秒）
const TS_SKEW: u64 = 300;

#[derive(Debug)]
pub struct SessionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

/// PSK = HKDF(salt="iris-v1", ikm=password, info="psk", 32)
fn derive_psk(password: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"iris-v1"), password.as_bytes());
    let mut psk = [0u8; 32];
    hk.expand(b"psk", &mut psk).expect("HKDF psk 展开失败");
    psk
}

/// 会话密钥 = HKDF(shared, info="iris-session-v1", 64) → c2s ‖ s2c
fn derive_session(shared: &[u8; 32]) -> SessionKeys {
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut okm = [0u8; 64];
    hk.expand(b"iris-session-v1", &mut okm)
        .expect("HKDF session 展开失败");
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[..32]);
    s2c.copy_from_slice(&okm[32..]);
    SessionKeys { c2s, s2c }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// AEAD nonce = 前 4B 0 ‖ 后 8B u64 BE。握手仅用两个值：
/// C→S n=0，S→C n=1（两方向共享同一 psk，nonce 必须分离，对齐 Noise 的 n=0→1）。
fn aead_nonce(n: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    b
}

/// S→C 应答 AAD 构造顺序（两侧写死一致，勿改）：
/// eph_s(32) ‖ eph_c(32) ‖ ts_c(u64 BE) = 72B
/// 绑定客户端握手上下文，防旧会话 71B 应答拼接进新握手。
fn reply_aad(eph_s: &[u8], eph_c: &[u8], ts_c: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(72);
    aad.extend_from_slice(eph_s);
    aad.extend_from_slice(eph_c);
    aad.extend_from_slice(&ts_c.to_be_bytes());
    aad
}

fn aead_seal(key: &[u8; 32], nonce: u64, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(&aead_nonce(nonce)),
            Payload { msg: pt, aad },
        )
        .map_err(|_| "AEAD 加密失败".into())
}

fn aead_open(key: &[u8; 32], nonce: u64, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(&aead_nonce(nonce)),
            Payload { msg: ct, aad },
        )
        .map_err(|_| "握手认证失败".into())
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

/// 客户端握手（Task 8 client 接线前仅测试使用，故单独豁免）
#[allow(dead_code)]
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    password: &str,
) -> Result<SessionKeys, String> {
    let psk = derive_psk(password);
    // 临时密钥对
    let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_pub = PublicKey::from(&eph);
    // C→S: magic ‖ eph_c ‖ AEAD(n=0, aad=eph_c, ts‖rand)
    let ts = now_secs();
    let mut pt = Vec::with_capacity(24);
    pt.extend_from_slice(&ts.to_be_bytes());
    pt.extend_from_slice(&rand_bytes(16));
    let ct = aead_seal(&psk, 0, eph_pub.as_bytes(), &pt)?;
    let mut msg = Vec::with_capacity(2 + 32 + ct.len());
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(eph_pub.as_bytes());
    msg.extend_from_slice(&ct);
    io.write_all(&msg)
        .await
        .map_err(|e| format!("发送握手: {e}"))?;

    // 读 S→C: eph_s(32) ‖ AEAD(n=1, aad=eph_s‖eph_c‖ts, "iris-ok"‖rand)
    let mut eph_s_buf = [0u8; 32];
    io.read_exact(&mut eph_s_buf)
        .await
        .map_err(|e| format!("读服务端公钥: {e}"))?;
    let mut ct_s = [0u8; 39];
    io.read_exact(&mut ct_s)
        .await
        .map_err(|e| format!("读服务端应答: {e}"))?;
    let aad = reply_aad(&eph_s_buf, eph_pub.as_bytes(), ts);
    let pt_s = aead_open(&psk, 1, &aad, &ct_s)?;
    if !pt_s.starts_with(b"iris-ok") {
        return Err("服务端确认标记错误".into());
    }
    let shared = eph.diffie_hellman(&PublicKey::from(eph_s_buf)).to_bytes();
    Ok(derive_session(&shared))
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    password: &str,
) -> Result<SessionKeys, String> {
    let psk = derive_psk(password);
    // 读 C→S: magic(2) ‖ eph_c(32) ‖ ct(40)
    let mut magic = [0u8; 2];
    io.read_exact(&mut magic)
        .await
        .map_err(|e| format!("读魔数: {e}"))?;
    if magic != MAGIC {
        let _ = io.shutdown().await;
        return Err("魔数错误".into());
    }
    let mut eph_c_buf = [0u8; 32];
    io.read_exact(&mut eph_c_buf)
        .await
        .map_err(|e| format!("读客户端公钥: {e}"))?;
    let mut ct_c = [0u8; 40];
    io.read_exact(&mut ct_c)
        .await
        .map_err(|e| format!("读客户端认证: {e}"))?;
    let pt_c = match aead_open(&psk, 0, &eph_c_buf, &ct_c) {
        Ok(pt) => pt,
        Err(e) => {
            let _ = io.shutdown().await;
            return Err(e);
        }
    };
    // 时间戳窗口校验（防重放）
    let ts = u64::from_be_bytes(pt_c[..8].try_into().unwrap());
    let now = now_secs();
    let skew = ts.abs_diff(now);
    if skew > TS_SKEW {
        let _ = io.shutdown().await;
        return Err(format!("时间戳偏差 {skew}s 超限"));
    }

    // S→C: eph_s ‖ AEAD(n=1, aad=eph_s‖eph_c‖ts, "iris-ok"‖rand)
    let eph_s = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_s_pub = PublicKey::from(&eph_s);
    let mut pt_s = b"iris-ok".to_vec();
    pt_s.extend_from_slice(&rand_bytes(16));
    let aad = reply_aad(eph_s_pub.as_bytes(), &eph_c_buf, ts);
    let ct_s = aead_seal(&psk, 1, &aad, &pt_s)?;
    let mut msg = Vec::with_capacity(32 + ct_s.len());
    msg.extend_from_slice(eph_s_pub.as_bytes());
    msg.extend_from_slice(&ct_s);
    io.write_all(&msg)
        .await
        .map_err(|e| format!("发送应答: {e}"))?;

    let shared = eph_s.diffie_hellman(&PublicKey::from(eph_c_buf)).to_bytes();
    Ok(derive_session(&shared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn handshake_success_with_matching_password() {
        let (mut client_io, mut server_io) = duplex(1024);
        let password = "s3cret";
        let (c, s) = tokio::join!(
            client_handshake(&mut client_io, password),
            server_handshake(&mut server_io, password),
        );
        let ck = c.expect("client 握手成功");
        let sk = s.expect("server 握手成功");
        // 双方派生一致
        assert_eq!(ck.c2s, sk.c2s);
        assert_eq!(ck.s2c, sk.s2c);
        // 双向 key 不同
        assert_ne!(ck.c2s, ck.s2c);
    }

    #[tokio::test]
    async fn handshake_fails_on_wrong_password() {
        let (mut client_io, mut server_io) = duplex(1024);
        let (c, s) = tokio::join!(
            client_handshake(&mut client_io, "right"),
            server_handshake(&mut server_io, "wrong"),
        );
        // server 认证失败；client 收到的应答解密失败或连接关闭
        assert!(s.is_err() || c.is_err(), "密码不一致必须至少一端失败");
        if s.is_ok() {
            // 若 server 侧没失败（不该发生），client 必须失败
            assert!(c.is_err());
        }
    }

    /// S→C 应答必须绑定客户端握手上下文（eph_c + ts）且用独立 nonce=1：
    /// 旧式 AAD（仅 eph_s）与 n=1 或新 AAD 与 n=0 都必须解不开。
    #[tokio::test]
    async fn server_reply_binds_context_and_nonce() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let (mut client_io, mut server_io) = duplex(1024);
        let password = "pw";
        let psk = derive_psk(password);

        // 手扮 client：构造合法 C→S 消息（n=0, aad=eph_c）
        let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let eph_pub = PublicKey::from(&eph);
        let ts = now_secs();
        let mut pt_c = Vec::with_capacity(24);
        pt_c.extend_from_slice(&ts.to_be_bytes());
        pt_c.extend_from_slice(&rand_bytes(16));
        let ct_c = ChaCha20Poly1305::new(Key::from_slice(&psk))
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &pt_c,
                    aad: eph_pub.as_bytes(),
                },
            )
            .unwrap();
        let mut msg = Vec::with_capacity(2 + 32 + ct_c.len());
        msg.extend_from_slice(&MAGIC);
        msg.extend_from_slice(eph_pub.as_bytes());
        msg.extend_from_slice(&ct_c);
        client_io.write_all(&msg).await.unwrap();

        let server = tokio::spawn(async move { server_handshake(&mut server_io, password).await });

        // 读 S→C 应答
        let mut eph_s_buf = [0u8; 32];
        client_io.read_exact(&mut eph_s_buf).await.unwrap();
        let mut ct_s = [0u8; 39];
        client_io.read_exact(&mut ct_s).await.unwrap();

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&psk));
        let mut n1 = [0u8; 12];
        n1[4..].copy_from_slice(&1u64.to_be_bytes());
        let nonce1 = Nonce::from_slice(&n1);

        // 旧式 AAD（仅 eph_s，长度 32B）+ n=1 必须失败
        assert!(
            cipher
                .decrypt(
                    nonce1,
                    Payload {
                        msg: &ct_s,
                        aad: &eph_s_buf,
                    }
                )
                .is_err(),
            "仅 eph_s 的旧 AAD 必须解不开（应答已绑定客户端上下文）"
        );

        // 正确 AAD = eph_s ‖ eph_c ‖ ts（72B）+ n=1 必须成功
        let mut aad = Vec::with_capacity(72);
        aad.extend_from_slice(&eph_s_buf);
        aad.extend_from_slice(eph_pub.as_bytes());
        aad.extend_from_slice(&ts.to_be_bytes());
        let pt_s = cipher
            .decrypt(
                nonce1,
                Payload {
                    msg: &ct_s,
                    aad: &aad,
                },
            )
            .expect("新 AAD + nonce=1 必须解密成功");
        assert!(pt_s.starts_with(b"iris-ok"));

        let sk = server.await.unwrap().expect("server 握手成功");
        assert_eq!(sk.c2s.len(), 32);
    }

    /// ts 与本地差 >300s 必须拒绝（超前/滞后两个方向都走同一路径）。
    #[tokio::test]
    async fn handshake_rejects_stale_timestamp() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let (mut client_io, mut server_io) = duplex(1024);
        let psk = derive_psk("pw");
        let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let eph_pub = PublicKey::from(&eph);
        // 滞后 400s（> TS_SKEW=300）
        let ts = now_secs() - 400;
        let mut pt_c = Vec::with_capacity(24);
        pt_c.extend_from_slice(&ts.to_be_bytes());
        pt_c.extend_from_slice(&rand_bytes(16));
        let ct_c = ChaCha20Poly1305::new(Key::from_slice(&psk))
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &pt_c,
                    aad: eph_pub.as_bytes(),
                },
            )
            .unwrap();
        let mut msg = Vec::with_capacity(2 + 32 + ct_c.len());
        msg.extend_from_slice(&MAGIC);
        msg.extend_from_slice(eph_pub.as_bytes());
        msg.extend_from_slice(&ct_c);
        client_io.write_all(&msg).await.unwrap();
        drop(client_io);

        let r = server_handshake(&mut server_io, "pw").await;
        let e = r.expect_err("时间戳超 300s 必须拒绝");
        assert!(e.contains("时间戳"), "错误须指明时间戳偏差，实得: {e}");
    }

    /// read_exact 中途 EOF（截断在不同阶段）必须报错而非挂死/误成功。
    #[tokio::test]
    async fn handshake_rejects_truncated_stream() {
        // 阶段一：截断在客户端公钥读取（magic 完整 + 10B 公钥）
        let (mut c1, mut s1) = duplex(1024);
        c1.write_all(&MAGIC).await.unwrap();
        c1.write_all(&[7u8; 10]).await.unwrap();
        drop(c1);
        let r1 = server_handshake(&mut s1, "pw").await;
        assert!(r1.is_err(), "截断在公钥阶段必须报错");

        // 阶段二：截断在客户端密文读取（header 完整 + 20/40B 密文）
        let (mut c2, mut s2) = duplex(1024);
        c2.write_all(&MAGIC).await.unwrap();
        c2.write_all(&[9u8; 32]).await.unwrap();
        c2.write_all(&[1u8; 20]).await.unwrap();
        drop(c2);
        let r2 = server_handshake(&mut s2, "pw").await;
        assert!(r2.is_err(), "截断在密文阶段必须报错");
    }

    #[tokio::test]
    async fn handshake_fails_on_garbage_magic() {
        let (mut client_io, mut server_io) = duplex(1024);
        use tokio::io::AsyncWriteExt as _;
        client_io
            .write_all(b"\x00\x00not-iris-garbage-padding-here")
            .await
            .unwrap();
        drop(client_io);
        let r = server_handshake(&mut server_io, "pw").await;
        assert!(r.is_err(), "魔数错误必须拒绝");
    }

    #[test]
    fn psk_is_deterministic_and_key_dependent() {
        assert_eq!(derive_psk("abc"), derive_psk("abc"));
        assert_ne!(derive_psk("abc"), derive_psk("abd"));
    }

    #[test]
    fn session_derivation_is_stable() {
        let shared = [42u8; 32];
        let a = derive_session(&shared);
        let b = derive_session(&shared);
        assert_eq!(a.c2s, b.c2s);
        assert_ne!(a.c2s, a.s2c);
    }
}
