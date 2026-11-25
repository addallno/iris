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
