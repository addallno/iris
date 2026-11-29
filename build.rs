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

    // DT_NEEDED 校验（fail-fast）：musl 编译器产物的动态依赖是 soname `libc.so`，
    // 宿主 glibc 上该路径是 ASCII linker script，LD_PRELOAD 加载即报 invalid ELF header。
    // 选对编译器后此检查是回归防线；命中即说明候选链全部退化到了 musl。
    if let Some(bad) = musl_needed(&so) {
        panic!(
            "iris_preload.so 依赖异常：{bad}。preload .so 须注入宿主 glibc 进程，\
             请安装 glibc 交叉编译器，或设置 CC_{target} 指向 glibc 系 gcc"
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

/// 检查 .so 的 DT_NEEDED 是否含 musl 的 soname `libc.so`（宿主 glibc 下为无效 ASCII linker
/// script）。返回 Some(描述) 表示命中。解析 ELF64 program headers → PT_DYNAMIC → dynstr。
fn musl_needed(so: &std::path::Path) -> Option<String> {
    let data = std::fs::read(so).ok()?;
    if data.len() < 64 || data[..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 2 {
        return None; // 非 ELF64 交给 e_machine 校验报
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
        if name == "libc.so" {
            return Some(format!("DT_NEEDED 引用了 musl soname `{name}`"));
        }
    }
    None
}
