//! 统一收据输出：一律 stderr，前缀两空格（TUI.md 收据规范）。
//! ok 自 Task 2 起接线，此处先放行未使用（clippy -D warnings 门）。
#![allow(dead_code)]

/// 成功收据：`  ok <msg>`
pub fn ok(msg: &str) {
    eprintln!("  ok {msg}");
}

/// 失败收据：`  err <msg>`
pub fn err(msg: &str) {
    eprintln!("  err {msg}");
}
