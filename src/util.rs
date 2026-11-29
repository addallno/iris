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
    eprintln!("  ok {msg}");
}

/// 失败收据：`  err <msg>`
pub fn err(msg: &str) {
    eprintln!("  err {msg}");
}
