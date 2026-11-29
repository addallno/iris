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

    // 选 C 编译器：.so 经 LD_PRELOAD 注入宿主 glibc 进程，必须用 glibc 系编译器——
    // musl-gcc 产出的 .so 其 DT_NEEDED 是 musl 的 soname `libc.so`（宿主上是 ASCII linker
    // script），ld.so 加载即报 invalid ELF header（v0.1.2 踩坑）。
    // 优先级：CC_<TARGET> → CC → {arch}-linux-gnu-gcc → cc；musl-gcc 仅作最后兜底，
    // 若仍产出 musl NEEDED 会由下方 libc_needed 校验拦下。
    let candidates: Vec<String> = {
        let mut v = Vec::new();
        if let Ok(cc) = env::var(format!("CC_{}", target.replace('-', "_"))) {
            v.push(cc);
        }
        if let Ok(cc) = env::var("CC") {
            v.push(cc);
        }
        if target.starts_with("aarch64-") {
            v.push("aarch64-linux-gnu-gcc".into());
            v.push("aarch64-linux-musl-gcc".into());
        }
        if target.starts_with("x86_64-") {
            v.push("x86_64-linux-gnu-gcc".into());
            v.push("x86_64-linux-musl-gcc".into());
        }
        v.push("cc".into());
        v.push("musl-gcc".into());
        v
    };

    // 逐候选校验：每个候选编译成功后立即验架构 + glibc 依赖（.so 须注入宿主 glibc 进程，
    // musl 产物 DT_NEEDED 是 soname `libc.so`，宿主上是 ASCII linker script，LD_PRELOAD
    // 即报 invalid ELF header，v0.1.2 踩坑），不合格换下一个；全部失败汇总报错。
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let expected = expected_e_machine(&arch);
    let mut reasons: Vec<String> = Vec::new();
    let mut chosen = None;
    for cc in &candidates {
        let st = Command::new(cc)
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&so)
            .arg(src)
            .status();
        match st {
            Ok(s) if s.success() => match validate_so(&so, expected) {
                Ok(()) => {
                    chosen = Some(cc.clone());
                    break;
                }
                Err(e) => reasons.push(format!("{cc} 产物不合格：{e}")),
            },
            Ok(s) => reasons.push(format!("{cc} 退出码 {s}")),
            Err(e) => reasons.push(format!("{cc} 无法执行: {e}")),
        }
    }
    if chosen.is_none() {
        panic!(
            "无法产出合格的 iris_preload.so（要求 NEEDED 含 glibc `libc.so.6` + 目标架构），\
             请安装 glibc 系交叉编译器（如 gcc-aarch64-linux-gnu）或设置 CC_{target}：\n  {}",
            reasons.join("\n  ")
        );
    }
}

/// 校验 .so：e_machine 与目标架构一致（仅当架构已知），且 DT_NEEDED 必须含 glibc
/// `libc.so.6`（排除 musl 产物——其 soname 为 `libc.so`，宿主 glibc 下是无效文本文件）。
fn validate_so(so: &std::path::Path, expected: Option<u16>) -> Result<(), String> {
    let got = elf_e_machine(so);
    if let Some(exp) = expected {
        if got != Some(exp) {
            return Err(format!(
                "e_machine 期望 0x{exp:X}，实际 {:?}",
                got.map(|g| format!("0x{g:X}"))
            ));
        }
    }
    match needed_libs(so) {
        None => Err("无法解析 ELF64/PT_DYNAMIC/DT_NEEDED".into()),
        Some(list) => {
            if list.iter().any(|n| n == "libc.so.6") {
                Ok(())
            } else {
                Err(format!("DT_NEEDED={list:?}，缺 glibc `libc.so.6`"))
            }
        }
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

/// 解析 .so 的 DT_NEEDED 列表（ELF64 program headers → PT_DYNAMIC → dynstr）。
/// 解析失败返回 None。
fn needed_libs(so: &std::path::Path) -> Option<Vec<String>> {
    let data = std::fs::read(so).ok()?;
    if data.len() < 64 || data[..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 2 {
        return None; // 非 ELF64
    }
    fn rd_u16(d: &[u8], o: usize) -> Option<u16> {
        Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
    }
    fn rd_u32(d: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
    }
    fn rd_u64(d: &[u8], o: usize) -> Option<u64> {
        Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?))
    }
    let (u16_at, u32_at, u64_at) = (
        |o| rd_u16(&data, o),
        |o| rd_u32(&data, o),
        |o| rd_u64(&data, o),
    );
    let phoff = u64_at(32)? as usize;
    let phentsize = u16_at(54)? as usize;
    let phnum = u16_at(56)? as usize;

    // program headers：收集 PT_DYNAMIC 与 PT_LOAD（vaddr → 文件偏移换算）
    let mut dyn_off = None;
    let mut dyn_sz = 0usize;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new(); // (p_vaddr, p_offset, p_filesz)
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if p + 56 > data.len() {
            return None;
        }
        let p_type = u32_at(p)?;
        let p_offset = u64_at(p + 8)? as usize;
        let p_vaddr = u64_at(p + 16)?;
        let p_filesz = u64_at(p + 32)? as usize;
        match p_type {
            2 => {
                dyn_off = Some(p_offset);
                dyn_sz = p_filesz;
            }
            1 => loads.push((p_vaddr, p_offset as u64, p_filesz as u64)),
            _ => {}
        }
    }
    let v2f = |vaddr: u64| -> Option<usize> {
        for (va, off, sz) in &loads {
            if vaddr >= *va && vaddr < *va + *sz {
                return Some((off + (vaddr - *va)) as usize);
            }
        }
        None
    };

    let dyn_off = dyn_off?;
    // 遍历 dynamic entries：DT_STRTAB(5) 取字符串表 vaddr，DT_NEEDED(1) 取偏移
    let mut strtab_vaddr = 0u64;
    let mut needed_offs: Vec<u64> = Vec::new();
    let mut i = 0;
    while i + 16 <= dyn_sz {
        let e = dyn_off + i;
        if e + 16 > data.len() {
            break;
        }
        let tag = u64_at(e)? as i64;
        let val = u64_at(e + 8)?;
        match tag {
            0 => break, // DT_NULL
            1 => needed_offs.push(val),
            5 => strtab_vaddr = val,
            _ => {}
        }
        i += 16;
    }
    let strtab = v2f(strtab_vaddr)?;
    let mut names = Vec::new();
    for off in needed_offs {
        let start = strtab + off as usize;
        if start >= data.len() {
            continue;
        }
        let end = data[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(data.len());
        let name = std::str::from_utf8(&data[start..end]).unwrap_or("");
        names.push(name.to_string());
    }
    Some(names)
}
