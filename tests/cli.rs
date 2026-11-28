use std::process::Command;

#[test]
fn version_prints_semver_on_stdout() {
    let out = Command::new(env!("CARGO_BIN_EXE_iris"))
        .arg("version")
        .output()
        .expect("运行 iris version");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "stdout 应含版本号，实得: {stdout}"
    );
}

#[test]
fn preload_so_embedded_is_elf_shared() {
    let so = iris::run::PRELOAD_SO;
    assert!(so.len() > 1000, ".so 不应是空文件");
    assert_eq!(&so[..4], b"\x7fELF", "应为 ELF");
    assert_eq!(so[16], 3, "e_type=ET_DYN(3) 共享库");
    // ELF64 小端：e_machine @18（u16 小端序）；x86_64=0x3E，aarch64=0xB7
    let e_machine = u16::from_le_bytes([so[18], so[19]]);
    let expect = if cfg!(target_arch = "x86_64") {
        0x3E
    } else if cfg!(target_arch = "aarch64") {
        0xB7
    } else {
        panic!("未知目标架构")
    };
    assert_eq!(
        e_machine, expect,
        "preload .so 的 e_machine 应与目标架构一致"
    );
}

#[test]
fn run_without_cmd_errors() {
    let out = Command::new(env!("CARGO_BIN_EXE_iris"))
        .args(["run"])
        .output()
        .expect("运行 iris run");
    assert!(!out.status.success(), "缺命令应失败退出");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("缺少要执行的命令"), "得到: {err}");
}

#[test]
fn top_help_lists_all_m1_subcommands() {
    let out = Command::new(env!("CARGO_BIN_EXE_iris"))
        .arg("--help")
        .output()
        .expect("运行 iris --help");
    assert!(out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for sub in ["serve", "run", "shell", "keygen", "config", "version"] {
        assert!(text.contains(sub), "顶层 help 缺少子命令 {sub}:\n{text}");
    }
    // 隐藏子命令不得出现
    assert!(
        !text.contains("__entry"),
        "隐藏子命令 __entry 不应出现在 help"
    );
}
