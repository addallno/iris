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

    // 架构校验（fail-fast）：交叉编译时若编译器候选链误选 host gcc，会把 x86_64 .so 嵌进
    // 目标架构二进制；编译产物生成后读 ELF header 校验 e_machine，与目标架构期望值不符则 panic。
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let expected = expected_e_machine(&arch);
    let got = elf_e_machine(&so);
    if expected != got {
        let expected_val = expected.unwrap_or(0x0);
        let got_val = got.unwrap_or(0x0);
        panic!(
            "iris_preload.so 内嵌架构与目标不符：期望 e_machine=0x{:X}，实际 e_machine=0x{:X}",
            expected_val, got_val
        );
    }
}

/// 目标架构 → ELF e_machine 期望值（x86_64=0x3E，aarch64=0xB7）。
fn expected_e_machine(arch: &str) -> Option<u16> {
    match arch {
        "x86_64" => Some(0x3E),
        "aarch64" => Some(0xB7),
        _ => None,
    }
}

/// 从 .so 文件头解析 e_machine：ELF64 小端，e_machine 在偏移 18（u16 小端序）。
fn elf_e_machine(so: &std::path::Path) -> Option<u16> {
    let mut header = [0u8; 20];
    let mut file = std::fs::File::open(so).ok()?;
    std::io::Read::read_exact(&mut file, &mut header).ok()?;
    if header[..4] != [0x7f, b'E', b'L', b'F'] {
        return None;
    }
    Some(u16::from_le_bytes([header[18], header[19]]))
}
