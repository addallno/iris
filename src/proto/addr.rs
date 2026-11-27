//! 目标地址编解码：与 SOCKS5 ATYP 同构，帧层与 SOCKS/HTTP 层复用。

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[derive(Debug, Clone, PartialEq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    /// SOCKS5 ATYP 风格编码
    pub fn encode(&self) -> Vec<u8> {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                let mut out = vec![0x01];
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
                out
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                let mut out = vec![0x04];
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
                out
            }
            TargetAddr::Domain(host, port) => {
                let name = host.as_bytes();
                assert!(
                    name.len() <= u8::MAX as usize,
                    "域名超长：{} 字节 > 上限 255，拒绝编码",
                    name.len()
                );
                let mut out = vec![0x03, name.len() as u8];
                out.extend_from_slice(name);
                out.extend_from_slice(&port.to_be_bytes());
                out
            }
        }
    }

    /// 解码；返回地址与消费字节数
    pub fn decode(buf: &[u8]) -> Result<(TargetAddr, usize), String> {
        let atyp = *buf.first().ok_or("地址为空")?;
        match atyp {
            0x01 => {
                let b = buf.get(1..7).ok_or("IPv4 地址截断")?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                Ok((
                    TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                    7,
                ))
            }
            0x04 => {
                let b = buf.get(1..19).ok_or("IPv6 地址截断")?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b[..16]);
                let port = u16::from_be_bytes([b[16], b[17]]);
                Ok((
                    TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(octets),
                        port,
                        0,
                        0,
                    ))),
                    19,
                ))
            }
            0x03 => {
                let len = *buf.get(1).ok_or("域名长度缺失")? as usize;
                let end = 2 + len + 2;
                let b = buf.get(2..end).ok_or("域名截断")?;
                let host = std::str::from_utf8(&b[..len]).map_err(|_| "域名非 UTF-8")?;
                let port = u16::from_be_bytes([b[len], b[len + 1]]);
                Ok((TargetAddr::Domain(host.to_string(), port), end))
            }
            other => Err(format!("未知 ATYP {other:#04x}")),
        }
    }

    /// 目标端口（Task 8 client 接线前仅测试使用，故单独豁免）
    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(sa) => sa.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;

    #[test]
    fn roundtrip_ipv4() {
        let a = TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(1, 2, 3, 4),
            443,
        )));
        let bytes = a.encode();
        assert_eq!(bytes, vec![0x01, 1, 2, 3, 4, 0x01, 0xbb]);
        let (decoded, used) = TargetAddr::decode(&bytes).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(used, 7);
    }

    #[test]
    fn roundtrip_domain() {
        let a = TargetAddr::Domain("example.com".into(), 80);
        let bytes = a.encode();
        assert_eq!(bytes[0], 0x03);
        assert_eq!(bytes[1], 11);
        let (decoded, used) = TargetAddr::decode(&bytes).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(used, 2 + 11 + 2);
    }

    #[test]
    fn roundtrip_ipv6() {
        let a = TargetAddr::Ip("[2001:db8::1]:8080".parse().unwrap());
        let bytes = a.encode();
        assert_eq!(bytes[0], 0x04);
        let (decoded, used) = TargetAddr::decode(&bytes).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(used, 1 + 16 + 2);
    }

    #[test]
    fn decode_rejects_truncated() {
        assert!(TargetAddr::decode(&[0x01, 1, 2]).is_err());
        assert!(TargetAddr::decode(&[0x03, 20, b'a']).is_err());
        assert!(TargetAddr::decode(&[]).is_err());
    }

    #[test]
    #[should_panic(expected = "域名超长")]
    fn encode_rejects_oversized_domain() {
        let long = "a".repeat(300);
        let _ = TargetAddr::Domain(long, 443).encode();
    }

    #[test]
    fn port_accessor() {
        assert_eq!(TargetAddr::Domain("a.com".into(), 9).port(), 9);
        assert_eq!(TargetAddr::Ip("127.0.0.1:7".parse().unwrap()).port(), 7);
    }
}
