//! 终端样式与统一收据输出（对齐 fqdt util 风格）。

use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

/// 颜色总开关：NO_COLOR / CLICOLOR=0 / stdout 非 TTY 时关闭
static COLOR_ON: AtomicBool = AtomicBool::new(true);

/// 初始化颜色开关
pub fn init_color() {
    let off = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || std::env::var("CLICOLOR").is_ok_and(|v| v == "0")
        || !std::io::stdout().is_terminal();
    COLOR_ON.store(!off, Ordering::Relaxed);
}

/// ANSI 语义色：颜色关闭时输出空串
#[derive(Clone, Copy)]
pub struct Color(&'static str);

impl std::fmt::Display for Color {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if COLOR_ON.load(Ordering::Relaxed) {
            f.write_str("\x1b[")?;
            f.write_str(self.0)?;
            f.write_str("m")
        } else {
            Ok(())
        }
    }
}

pub static RST: Color = Color("0");
pub static DIM: Color = Color("2");
pub static CYAN: Color = Color("1;36");
/// help 段落标题：加粗 + 下划线
pub static TITLE: Color = Color("1;4");

/// 写一行到 stdout；下游管道关闭时静默退出
pub fn emit_line(s: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{s}").is_err() {
        std::process::exit(0);
    }
}

/// 成功收据：`  ok <msg>`
pub fn ok(msg: &str) {
    emit("  ok", msg);
}

/// 失败收据：`  err <msg>`
pub fn err(msg: &str) {
    emit("  err", msg);
}

/// 日志输出目标：屏幕 stderr 和/或文件
struct Logger {
    /// 是否写 stderr；`-D` 后台运行时为 false
    to_stderr: bool,
    /// `-l` 指定的日志文件
    file: Option<std::sync::Mutex<std::fs::File>>,
}

static LOGGER: std::sync::OnceLock<Logger> = std::sync::OnceLock::new();

/// 初始化日志输出，须在任何 `ok`/`err` 之前调用
///
/// * `to_stderr` — 是否打到屏幕；前台 true，`-D` 后台 false
/// * `path` — 日志文件，给了则追加写入
pub fn init_log(to_stderr: bool, path: Option<&std::path::Path>) -> Result<(), String> {
    let file = match path {
        Some(p) => {
            rotate_if_big(p);
            if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("创建日志目录 {}: {e}", dir.display()))?;
            }
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map_err(|e| format!("打开日志 {}: {e}", p.display()))?;
            Some(std::sync::Mutex::new(f))
        }
        None => None,
    };
    // 已初始化则忽略，避免重复设置报错
    let _ = LOGGER.set(Logger { to_stderr, file });
    Ok(())
}

/// 日志轮转阈值：达到该字节数就把当前日志改名归档
pub const LOG_ROTATE_BYTES: u64 = 2 * 1024 * 1024;

/// 打开日志前调用：文件 ≥ [`LOG_ROTATE_BYTES`] 时改名成 `<name>.1` 归档
///
/// `rename` 在同目录内是原子操作，且目标已存在时直接覆盖旧档；
/// 归档失败不阻塞启动，继续追加原文件。
pub fn rotate_if_big(path: &std::path::Path) {
    let Ok(md) = std::fs::metadata(path) else {
        return;
    };
    if md.len() < LOG_ROTATE_BYTES {
        return;
    }
    let mut bak = path.as_os_str().to_owned();
    bak.push(".1");
    let _ = std::fs::rename(path, std::path::Path::new(&bak));
}

/// 写一行日志：屏幕保持原格式，文件侧补时间戳便于事后排查
fn emit(level: &str, msg: &str) {
    match LOGGER.get() {
        None => eprintln!("{level} {msg}"),
        Some(lg) => {
            if lg.to_stderr {
                eprintln!("{level} {msg}");
            }
            if let Some(f) = &lg.file {
                log_line(f, level, msg);
            }
        }
    }
}

/// 写一行到日志文件：`MM-DD HH:MM:SS <level> <msg>`
fn log_line(f: &std::sync::Mutex<std::fs::File>, level: &str, msg: &str) {
    let line = format!("{} {level} {msg}\n", timestamp());
    if let Ok(mut g) = f.lock() {
        let _ = std::io::Write::write_all(&mut *g, line.as_bytes());
    }
}

/// 日志时间戳 `MM-DD HH:MM:SS`（本地时区，走 libc localtime_r）
#[cfg(unix)]
fn timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return "-".to_string();
        }
        format!(
            "{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

#[cfg(not(unix))]
fn timestamp() -> String {
    "-".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_line_writes_timestamped_line() {
        let dir = std::env::temp_dir().join(format!("iris-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.log");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .unwrap();
        let m = std::sync::Mutex::new(f);
        log_line(&m, "  ok", "设备已连接");
        log_line(&m, "  err", "出站失败");
        drop(m);
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(s.contains("  ok 设备已连接"), "内容: {s}");
        assert!(s.contains("  err 出站失败"), "内容: {s}");
        // 时间戳形如 11-29（MM-DD），跟在行首
        let first = s.lines().next().unwrap();
        let ts = first.split_whitespace().next().unwrap();
        assert_eq!(ts.len(), 5, "时间戳应为 MM-DD: {ts}");
        assert_eq!(&ts[2..3], "-", "MM-DD 中间应为连字符: {ts}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_log_fails_on_unwritable_path_without_setting_logger() {
        // /dev/null 是文件，在它下面建目录必然失败
        let r = init_log(false, Some(std::path::Path::new("/dev/null/iris.log")));
        assert!(r.is_err(), "不可写路径应报错");
        assert!(r.unwrap_err().contains("日志"), "错误应指明日志路径问题");
    }

    #[test]
    fn timestamp_has_expected_shape() {
        let t = timestamp();
        // unix 下 MM-DD HH:MM:SS，非 unix 为 "-"
        if cfg!(unix) {
            assert_eq!(t.len(), 14, "时间戳长度: {t}");
            assert_eq!(&t[2..3], "-", "格式 MM-DD: {t}");
            assert_eq!(&t[5..6], " ", "日期与时间之间应有空格: {t}");
            assert_eq!(&t[8..9], ":", "格式 HH:MM:SS: {t}");
            assert_eq!(&t[11..12], ":", "格式 HH:MM:SS: {t}");
        }
    }

    /// 超阈值日志归档成 `.1`，原路径腾空
    #[test]
    fn rotate_moves_big_log_to_archive() {
        let dir = std::env::temp_dir().join(format!("iris-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("serve.log");
        let big = vec![b'x'; (LOG_ROTATE_BYTES + 10) as usize];
        std::fs::write(&p, &big).unwrap();
        rotate_if_big(&p);
        assert!(!p.exists(), "超阈值日志应被移走");
        let bak = dir.join("serve.log.1");
        assert_eq!(
            std::fs::metadata(&bak).unwrap().len(),
            big.len() as u64,
            "归档应保留原内容"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 小日志不动，也不产生归档
    #[test]
    fn rotate_keeps_small_log() {
        let dir = std::env::temp_dir().join(format!("iris-rot2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("serve.log");
        std::fs::write(&p, b"short").unwrap();
        rotate_if_big(&p);
        assert!(p.exists(), "小日志不应被归档");
        assert!(!dir.join("serve.log.1").exists(), "不应产生归档文件");
        // 不存在的文件静默返回
        rotate_if_big(&dir.join("nope.log"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
