//! 编译 preload/iris_preload.c 为 .so 并放进 OUT_DIR（主码 include_bytes! 内嵌）。
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=preload/iris_preload.c");
    let target = env::var("TARGET").unwrap_or_default();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let so = out.join("iris_preload.so");
    let src = "preload/iris_preload.c";

    // 选 C 编译器：交叉 aarch64-musl 时优先 CC_<TARGET>/CC，其次 {arch}-linux-musl-gcc → musl-gcc → cc
    let candidates: Vec<String> = {
        let mut v = Vec::new();
        if let Ok(cc) = env::var(format!("CC_{}", target.replace('-', "_"))) {
            v.push(cc);
        }
        if let Ok(cc) = env::var("CC") {
            v.push(cc);
        }
        if target.starts_with("aarch64-") {
            v.push("aarch64-linux-musl-gcc".into());
        }
        if target.starts_with("x86_64-") {
            v.push("x86_64-linux-musl-gcc".into());
        }
        v.push("musl-gcc".into());
        v.push("cc".into());
        v
    };

    let mut last_err = String::new();
    let mut chosen = None;
    for cc in &candidates {
        let st = Command::new(cc)
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&so)
            .arg(src)
            .status();
        match st {
            Ok(s) if s.success() => {
                chosen = Some(cc.clone());
                break;
            }
            Ok(s) => last_err = format!("{cc} 退出码 {s}"),
            Err(e) => last_err = format!("{cc} 无法执行: {e}"),
        }
    }
    if chosen.is_none() {
        panic!("无法编译 iris_preload.so，尝试过 {candidates:?}，最后错误: {last_err}");
    }
}
