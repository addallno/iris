//! run/shell/__entry：LD_PRELOAD 进程包装与本地 SOCKS 出口（Task 11 填充）。

/// 内嵌的 LD_PRELOAD 劫持库（build.rs 编译产物）。
// Task 11 的 run/shell 负责写出并加载它，当前先允许未使用以保持三绿。
#[allow(dead_code)]
pub const PRELOAD_SO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/iris_preload.so"));
