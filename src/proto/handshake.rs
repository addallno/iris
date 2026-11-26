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

fn aead_seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: pt, aad })
        .map_err(|_| "AEAD 加密失败".into())
}

fn aead_open(key: &[u8; 32], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: ct, aad })
        .map_err(|_| "握手认证失败".into())
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    password: &str,
) -> Result<SessionKeys, String> {
    let psk = derive_psk(password);
    // 临时密钥对
    let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_pub = PublicKey::from(&eph);
    // C→S: magic ‖ eph_c ‖ AEAD(ts‖rand, aad=eph_c)
    let mut pt = Vec::with_capacity(24);
    pt.extend_from_slice(&now_secs().to_be_bytes());
    pt.extend_from_slice(&rand_bytes(16));
    let ct = aead_seal(&psk, eph_pub.as_bytes(), &pt)?;
    let mut msg = Vec::with_capacity(2 + 32 + ct.len());
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(eph_pub.as_bytes());
    msg.extend_from_slice(&ct);
    io.write_all(&msg)
        .await
        .map_err(|e| format!("发送握手: {e}"))?;

    // 读 S→C: eph_s(32) ‖ AEAD("iris-ok"‖rand, aad=eph_s)
    let mut eph_s_buf = [0u8; 32];
    io.read_exact(&mut eph_s_buf)
        .await
        .map_err(|e| format!("读服务端公钥: {e}"))?;
    let mut ct_s = [0u8; 39];
    io.read_exact(&mut ct_s)
        .await
        .map_err(|e| format!("读服务端应答: {e}"))?;
    let pt_s = aead_open(&psk, &eph_s_buf, &ct_s)?;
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
    let pt_c = match aead_open(&psk, &eph_c_buf, &ct_c) {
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

    // S→C: eph_s ‖ AEAD("iris-ok"‖rand, aad=eph_s)
    let eph_s = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_s_pub = PublicKey::from(&eph_s);
    let mut pt_s = b"iris-ok".to_vec();
    pt_s.extend_from_slice(&rand_bytes(16));
    let ct_s = aead_seal(&psk, eph_s_pub.as_bytes(), &pt_s)?;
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
