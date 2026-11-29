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

/// 已知配置键列表，顺序即展示顺序
pub const KNOWN_KEYS: &[&str] = &[
    "client.server",
    "client.password",
    "serve.bind",
    "serve.port",
    "serve.password",
];

/// 判断键是否为密码类，展示与收据需打码
pub fn is_secret_key(key: &str) -> bool {
    matches!(key, "client.password" | "serve.password")
}

/// 密码打码：空=未设置，≤4 字符全遮，否则保留末 4 字符，按字符截取
pub fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        return "(未设置)".into();
    }
    let n = s.chars().count();
    if n > 4 {
        let tail: String = s.chars().skip(n - 4).collect();
        format!("***{tail}")
    } else {
        "***".into()
    }
}

/// 按键取值；未知键返回 Err
pub fn get_value(cfg: &Config, key: &str) -> Result<String, String> {
    match key {
        "client.server" => Ok(cfg.client.server.clone()),
        "client.password" => Ok(cfg.client.password.clone()),
        "serve.bind" => Ok(cfg.serve.bind.clone()),
        "serve.port" => Ok(cfg.serve.port.to_string()),
        "serve.password" => Ok(cfg.serve.password.clone()),
        _ => Err(format!("未知键: {key}，get -a 查看全部")),
    }
}

/// 按键设置值并校验；未知键或值非法返回 Err
pub fn set_value(cfg: &mut Config, key: &str, value: &str) -> Result<(), String> {
    match key {
        "client.server" => {
            if value.is_empty() {
                return Err("client.server 不能为空".into());
            }
            cfg.client.server = value.to_string();
        }
        "client.password" => {
            cfg.client.password = value.to_string();
        }
        "serve.bind" => {
            if value.is_empty() {
                return Err("serve.bind 不能为空".into());
            }
            cfg.serve.bind = value.to_string();
        }
        "serve.port" => {
            let port: u16 = value
                .parse()
                .map_err(|_| "port 须为 0-65535 整数".to_string())?;
            cfg.serve.port = port;
        }
        "serve.password" => {
            cfg.serve.password = value.to_string();
        }
        _ => return Err(format!("未知键: {key}，get -a 查看全部")),
    }
    Ok(())
}

/// 按键恢复默认值；未知键返回 Err
pub fn unset_value(cfg: &mut Config, key: &str) -> Result<(), String> {
    let def = Config::default();
    match key {
        "client.server" => cfg.client.server = def.client.server,
        "client.password" => cfg.client.password = def.client.password,
        "serve.bind" => cfg.serve.bind = def.serve.bind,
        "serve.port" => cfg.serve.port = def.serve.port,
        "serve.password" => cfg.serve.password = def.serve.password,
        _ => return Err(format!("未知键: {key}，get -a 查看全部")),
    }
    Ok(())
}

/// 将键值格式化为展示文本，密码类打码
pub fn display_value(cfg: &Config, key: &str) -> Result<String, String> {
    let v = get_value(cfg, key)?;
    if is_secret_key(key) {
        Ok(mask_secret(&v))
    } else {
        Ok(v)
    }
}

/// 生成默认配置文件；已存在且未 force 返回 Ok(false)
pub fn init_at(path: &Path, force: bool) -> Result<bool, String> {
    if path.exists() && !force {
        return Ok(false);
    }
    save_to(path, &Config::default())?;
    Ok(true)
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

    fn temp_cfg_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-cfg-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("config.toml")
    }

    #[test]
    fn get_value_reads_all_keys() {
        let mut cfg = Config::default();
        cfg.client.server = "1.2.3.4:18888".into();
        cfg.client.password = "secret123".into();
        cfg.serve.bind = "127.0.0.1".into();
        cfg.serve.port = 9999;
        cfg.serve.password = "spw".into();
        assert_eq!(get_value(&cfg, "client.server").unwrap(), "1.2.3.4:18888");
        assert_eq!(get_value(&cfg, "client.password").unwrap(), "secret123");
        assert_eq!(get_value(&cfg, "serve.bind").unwrap(), "127.0.0.1");
        assert_eq!(get_value(&cfg, "serve.port").unwrap(), "9999");
        assert_eq!(get_value(&cfg, "serve.password").unwrap(), "spw");
        assert!(get_value(&cfg, "no.such").unwrap_err().contains("未知键"));
    }

    #[test]
    fn set_value_updates_and_validates() {
        let path = temp_cfg_path("set");
        let mut cfg = Config::default();
        set_value(&mut cfg, "client.server", "10.0.0.1:18888").unwrap();
        set_value(&mut cfg, "client.password", "pw").unwrap();
        set_value(&mut cfg, "serve.bind", "127.0.0.1").unwrap();
        set_value(&mut cfg, "serve.port", "8080").unwrap();
        set_value(&mut cfg, "serve.password", "sp").unwrap();
        save_to(&path, &cfg).unwrap();
        let loaded = load_from(&path).unwrap();
        assert_eq!(loaded.client.server, "10.0.0.1:18888");
        assert_eq!(loaded.serve.port, 8080);
        assert_eq!(loaded.serve.bind, "127.0.0.1");

        let err = set_value(&mut cfg, "serve.port", "abc").unwrap_err();
        assert!(err.contains("0-65535"));
        let err = set_value(&mut cfg, "serve.port", "70000").unwrap_err();
        assert!(err.contains("0-65535"));
        let err = set_value(&mut cfg, "serve.bind", "").unwrap_err();
        assert!(err.contains("不能为空"));
        let err = set_value(&mut cfg, "client.server", "").unwrap_err();
        assert!(err.contains("不能为空"));
        let err = set_value(&mut cfg, "bad.key", "x").unwrap_err();
        assert!(err.contains("未知键"));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn unset_value_restores_default() {
        let path = temp_cfg_path("unset");
        let mut cfg = Config::default();
        cfg.client.server = "1.1.1.1:1".into();
        cfg.client.password = "pw".into();
        cfg.serve.bind = "127.0.0.1".into();
        cfg.serve.port = 9999;
        cfg.serve.password = "sp".into();
        unset_value(&mut cfg, "client.server").unwrap();
        unset_value(&mut cfg, "client.password").unwrap();
        unset_value(&mut cfg, "serve.bind").unwrap();
        unset_value(&mut cfg, "serve.port").unwrap();
        unset_value(&mut cfg, "serve.password").unwrap();
        save_to(&path, &cfg).unwrap();
        let loaded = load_from(&path).unwrap();
        let def = Config::default();
        assert_eq!(loaded.client.server, def.client.server);
        assert_eq!(loaded.client.password, def.client.password);
        assert_eq!(loaded.serve.bind, def.serve.bind);
        assert_eq!(loaded.serve.port, def.serve.port);
        assert_eq!(loaded.serve.password, def.serve.password);
        assert!(unset_value(&mut cfg, "bad.key")
            .unwrap_err()
            .contains("未知键"));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn init_at_creates_default_and_respects_force() {
        let path = temp_cfg_path("init");
        std::fs::remove_file(&path).ok();
        let created = init_at(&path, false).unwrap();
        assert!(created);
        assert!(path.exists());
        let loaded = load_from(&path).unwrap();
        assert_eq!(loaded.serve.port, 18888);

        // 已存在且未 force：不覆盖
        let mut modified = loaded.clone();
        modified.serve.port = 12345;
        save_to(&path, &modified).unwrap();
        let created2 = init_at(&path, false).unwrap();
        assert!(!created2);
        let loaded2 = load_from(&path).unwrap();
        assert_eq!(loaded2.serve.port, 12345);

        // force 覆盖
        let created3 = init_at(&path, true).unwrap();
        assert!(created3);
        let loaded3 = load_from(&path).unwrap();
        assert_eq!(loaded3.serve.port, 18888);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn display_value_masks_secrets() {
        let mut cfg = Config::default();
        cfg.client.password = "abcdef123456".into();
        cfg.serve.password = "".into();
        assert_eq!(display_value(&cfg, "client.password").unwrap(), "***3456");
        assert_eq!(display_value(&cfg, "serve.password").unwrap(), "(未设置)");
        assert_eq!(display_value(&cfg, "serve.port").unwrap(), "18888");
    }
}
