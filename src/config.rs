//! 配置：$XDG_CONFIG_HOME/iris/config.toml（缺省 ~/.config/iris/config.toml）

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub client: ClientSection,
    #[serde(default)]
    pub serve: ServeSection,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientSection {
    /// 服务端地址 host:port
    #[serde(default)]
    pub server: String,
    /// 认证密码
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServeSection {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub password: String,
}

impl Default for ServeSection {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            port: default_port(),
            password: String::new(),
        }
    }
}

fn default_bind() -> String {
    "0.0.0.0".into()
}

fn default_port() -> u16 {
    18888
}

/// 配置文件路径
pub fn config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("iris").join("config.toml")
}

/// 加载配置；文件不存在返回默认值
pub fn load() -> Result<Config, String> {
    load_from(&config_path())
}

/// 按路径加载（测试用）
pub fn load_from(path: &Path) -> Result<Config, String> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("读配置 {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("解析配置 {}: {e}", path.display()))
}

/// 保存配置（自动建目录）
pub fn save(cfg: &Config) -> Result<(), String> {
    save_to(&config_path(), cfg)
}

/// 按路径保存（测试用）
pub fn save_to(path: &Path, cfg: &Config) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("建配置目录 {}: {e}", dir.display()))?;
    }
    let text = toml::to_string_pretty(cfg).map_err(|e| format!("序列化配置: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("写配置 {}: {e}", path.display()))
}

/// 生成 32 位 hex 密码
pub fn gen_password() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_password_is_32_hex_chars() {
        let pw = gen_password();
        assert_eq!(pw.len(), 32);
        assert!(pw.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(pw, gen_password());
    }

    #[test]
    fn default_config_has_port_18888() {
        let cfg = Config::default();
        assert_eq!(cfg.serve.port, 18888);
        assert_eq!(cfg.serve.bind, "0.0.0.0");
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("iris-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut cfg = Config::default();
        cfg.client.server = "1.2.3.4:18888".into();
        cfg.client.password = "pw123".into();
        cfg.serve.port = 9999;
        save_to(&path, &cfg).unwrap();
        let loaded = load_from(&path).unwrap();
        assert_eq!(loaded.client.server, "1.2.3.4:18888");
        assert_eq!(loaded.client.password, "pw123");
        assert_eq!(loaded.serve.port, 9999);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_missing_file_returns_default() {
        let path = std::env::temp_dir().join("iris-definitely-missing.toml");
        std::fs::remove_file(&path).ok();
        let cfg = load_from(&path).unwrap();
        assert_eq!(cfg.serve.port, 18888);
    }
}
