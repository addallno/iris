//! run/shell/__entry：LD_PRELOAD 进程包装与本地 SOCKS 出口。
use crate::client::Tunnel;
use crate::proto::addr::TargetAddr;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 内嵌的 LD_PRELOAD 劫持库（build.rs 编译产物）。
pub const PRELOAD_SO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/iris_preload.so"));

/// 缺命令统一文案：main 前置校验与 cmd_run 共用，避免漂移。
pub const MISSING_CMD_MSG: &str = "缺少要执行的命令，用法: iris run -- <cmd>...";

/// __entry：父进程死亡即自杀，随后起本地 SOCKS 入口并打 PORT 行。
pub async fn cmd_entry(server: String, password: String) -> Result<(), String> {
    // PR_SET_PDEATHSIG = 1，SIGTERM = 15
    unsafe {
        libc::prctl(1, 15, 0, 0, 0);
    }
    // prctl 注册前父进程可能已退出，补一次 getppid 兜底
    if unsafe { libc::getppid() } == 1 {
        return Err("父进程已退出".into());
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("绑定本地入口失败: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    // 先连隧道再报端口，避免父进程拿到 PORT 后目标立刻失败
    let tunnel = crate::client::Tunnel::connect(&server, &password).await?;

    println!("PORT {port}"); // 父进程靠这一行取端口（stdout 管道）
    use std::io::Write;
    std::io::stdout().flush().map_err(|e| e.to_string())?;

    loop {
        let (sock, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept 失败: {e}"))?;
        let t = tunnel.clone();
        tokio::spawn(async move {
            let _ = handle_local_socks(sock, t).await;
        });
    }
}

/// 本地入口：无认证 SOCKS5 握手后经隧道开流。
async fn handle_local_socks(sock: TcpStream, tunnel: std::sync::Arc<Tunnel>) -> Result<(), String> {
    let mut sock = sock;
    let target = socks5_handshake(&mut sock).await?;
    pump_via_tunnel(sock, tunnel, target).await
}

/// SOCKS5 无认证握手：读 greeting/CONNECT，回成功应答，返回目标地址。
/// 应答必须读满 10 字节（VER REP RSV ATYP BND.ADDR BND.PORT），
/// 否则 preload C 侧的 socks5_via_entry 会一直等剩余字节。
async fn socks5_handshake(sock: &mut TcpStream) -> Result<TargetAddr, String> {
    // greeting: VER NMETHODS METHODS，客户端固定发 05 01 00
    let mut g = [0u8; 3];
    sock.read_exact(&mut g).await.map_err(|e| e.to_string())?;
    if g[0] != 0x05 {
        return Err("非 SOCKS5".into());
    }
    sock.write_all(&[0x05, 0x00])
        .await
        .map_err(|e| e.to_string())?;

    // request: VER CMD RSV ATYP
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        return Err("仅支持 CONNECT".into());
    }

    // decode 约定 buf[0] = ATYP，故把已读的 ATYP 与剩余字节拼成完整缓冲
    let (target, _) = match hdr[3] {
        0x01 => {
            let mut rest = vec![0u8; 4 + 2];
            sock.read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
            let mut full = vec![hdr[3]];
            full.extend_from_slice(&rest);
            TargetAddr::decode(&full)?
        }
        0x04 => {
            let mut rest = vec![0u8; 16 + 2];
            sock.read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
            let mut full = vec![hdr[3]];
            full.extend_from_slice(&rest);
            TargetAddr::decode(&full)?
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut tail = vec![0u8; l[0] as usize + 2];
            sock.read_exact(&mut tail)
                .await
                .map_err(|e| e.to_string())?;
            let mut full = vec![0x03, l[0]];
            full.extend_from_slice(&tail);
            TargetAddr::decode(&full)?
        }
        _ => return Err("不支持的 ATYP".into()),
    };

    // CONNECT 成功应答：REP=0，绑定地址填 0.0.0.0:0（占位）
    sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    Ok(target)
}

/// 本地入口 ↔ 隧道流双向 relay，任一端结束即收工。
async fn pump_via_tunnel(
    local: TcpStream,
    tunnel: std::sync::Arc<Tunnel>,
    target: TargetAddr,
) -> Result<(), String> {
    let remote = tunnel.open_stream(target).await?;
    let (mut lr, mut lw) = tokio::io::split(local);
    let (mut rr, mut rw) = tokio::io::split(remote);
    let a = tokio::io::copy(&mut lr, &mut rw);
    let b = tokio::io::copy(&mut rr, &mut lw);
    tokio::select! {
        r = a => { let _ = r; }
        r = b => { let _ = r; }
    }
    Ok(())
}

/// iris run [--server S] [--password P] -- <cmd>...
pub async fn cmd_run(server: String, password: String, cmd: Vec<String>) -> Result<(), String> {
    if cmd.is_empty() {
        return Err(MISSING_CMD_MSG.into());
    }
    let (entry_port, entry_child) = spawn_entry(&server, &password).await?;

    // 释放 .so（XDG_RUNTIME_DIR/iris/preload-{arch}.so，0755）
    let so_path = write_preload_so()?;

    let mut child_cmd = std::process::Command::new(&cmd[0]);
    child_cmd.args(&cmd[1..]);
    child_cmd.env("LD_PRELOAD", &so_path);
    child_cmd.env("IRIS_ENTRY", format!("127.0.0.1:{entry_port}"));
    child_cmd.env("IRIS_SERVER", &server);
    // 保活到 exec：exec 成功后 pid 不变，__entry 的 PR_SET_PDEATHSIG 由目标退出触发
    let mut entry_child = entry_child;

    use std::os::unix::process::CommandExt;
    let err = child_cmd.exec(); // 不返回，除非失败
                                // exec 失败时本进程仍在，PDEATHSIG 不会触发，主动回收刚起的 __entry
    let _ = entry_child.kill();
    let _ = entry_child.wait(); // 回收僵尸，避免 kill 后子进程残留
    Err(format!("exec {} 失败: {err}", cmd[0]))
}

/// spawn `iris __entry`，读 PORT 行，返回 (port, child)。
async fn spawn_entry(server: &str, password: &str) -> Result<(u16, std::process::Child), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(exe)
        .args(["__entry", "--server", server, "--password", password])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("启动 __entry 失败: {e}"))?;
    let stdout = child.stdout.take().ok_or("无 stdout 管道")?;
    // 阻塞读一行（run 在 async 上下文，用 spawn_blocking）
    let port = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).ok()?;
        line.trim().strip_prefix("PORT ")?.parse::<u16>().ok()
    })
    .await
    .map_err(|e| e.to_string())?
    .ok_or("__entry 未返回 PORT")?;
    Ok((port, child))
}

/// 内嵌 .so 的内容指纹（16 hex），用作文件名后缀：不同构建各用各的文件，互不覆盖。
fn content_tag(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 写内嵌 .so 到 $XDG_RUNTIME_DIR/iris/preload-{arch}-{tag}.so（0755）。
///
/// 两条硬约束（2026-11-29 实测踩坑，曾导致上层进程被 SIGSEGV 杀死）：
/// 1. **内容寻址文件名**：debug/release 等不同构建各写各的文件，绝不用同一个固定名字互相覆盖；
/// 2. **原子发布**：先写同目录临时文件再 `rename`。若用 truncate+write 直接覆盖共享文件，
///    另一个 iris 进程刚派生、正要 exec 的子进程会读到**半截 ELF**，重定位落到零填充区 →
///    子进程 SIGSEGV（上层 Bun 报 `Segmentation fault at address 0x0`）。
fn write_preload_so() -> Result<String, String> {
    let base = std::env::var("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/tmp"));
    let dir = base.join("iris");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let arch = std::env::consts::ARCH;
    let tag = content_tag(PRELOAD_SO);
    let path = dir.join(format!("preload-{arch}-{tag}.so"));
    // 已存在且内容一致则跳过（读是安全的，只有写会伤到别人）
    let need = match std::fs::read(&path) {
        Ok(old) => old.as_slice() != PRELOAD_SO,
        Err(_) => true,
    };
    if need {
        let tmp = dir.join(format!(".preload-{arch}-{tag}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, PRELOAD_SO).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        // 同目录 rename 原子：读者要么看到旧的完整文件，要么看到新的完整文件
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
    }
    Ok(path.to_string_lossy().into_owned())
}

/// 构造 shell 交互包装命令：与 run 共用 entry+exec 路径（shell -c '...'）。
///
/// 提示符前缀用两套机制以兼容不同 shell：
/// - `PS1` 直设：sh/dash 系不重置 PS1，直接生效；
/// - `PROMPT_COMMAND`：bash 的 .bashrc 会覆盖 PS1，故在首次显示提示符时前置并自卸载。
///   注意：zsh 不认 PROMPT_COMMAND（用 precmd），其提示符前缀需另行适配。
fn shell_exec_cmd(shell: &str) -> Vec<String> {
    vec![
        shell.to_string(),
        "-c".into(),
        format!(
            "export PS1='[iris] $ '; export PROMPT_COMMAND='PS1=\"[iris] $PS1\"; unset PROMPT_COMMAND'; exec {shell} -i"
        ),
    ]
}

/// iris shell：开交互 shell，提示符带 [iris] 前缀，其余环境与 run 相同。
pub async fn cmd_shell(server: String, password: String) -> Result<(), String> {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    cmd_run(server, password, shell_exec_cmd(&shell)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn socks5_handshake_replies_ten_byte_connect_ok() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            socks5_handshake(&mut s).await
        });

        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        c.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);

        // CONNECT example.com:8080（ATYP=03 域名路径）
        c.write_all(&[0x05, 0x01, 0x00, 0x03, 11]).await.unwrap();
        c.write_all(b"example.com").await.unwrap();
        c.write_all(&8080u16.to_be_bytes()).await.unwrap();

        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01], "CONNECT 成功应答");
        let target = server.await.unwrap().unwrap();
        assert_eq!(target, TargetAddr::Domain("example.com".into(), 8080));
    }

    #[tokio::test]
    async fn cmd_run_empty_cmd_reports_missing() {
        let err = cmd_run(String::new(), String::new(), Vec::new())
            .await
            .unwrap_err();
        assert!(err.contains("缺少要执行的命令"), "得到: {err}");
    }

    #[test]
    fn write_preload_so_extracts_elf_with_mode_and_is_idempotent() {
        let base = std::env::temp_dir().join(format!("iris-run-so-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        std::env::set_var("XDG_RUNTIME_DIR", &base);

        let p = write_preload_so().unwrap();
        let path = PathBuf::from(&p);
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            format!(
                "preload-{}-{}.so",
                std::env::consts::ARCH,
                content_tag(PRELOAD_SO)
            )
        );
        assert_eq!(std::fs::read(&path).unwrap(), PRELOAD_SO);
        // 原子发布：成功后不应残留临时文件
        let leftovers = std::fs::read_dir(&base)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "不应残留 .tmp 临时文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "权限 {mode:o}");
        }

        assert_eq!(write_preload_so().unwrap(), p, "重复调用应返回同一路径");
        assert_eq!(std::fs::read(&path).unwrap(), PRELOAD_SO, "内容应幂等");
    }

    /// 起交互 shell、喂 `echo "PS1=<$PS1>"`，断言提示符含 [iris] 前缀。
    fn assert_shell_prompt_has_iris(shell: &str) {
        let cmd = shell_exec_cmd(shell);
        let mut child = std::process::Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("启动 {shell} 失败: {e}"));
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"echo \"PS1=<$PS1>\"\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("[iris]"),
            "{shell} 提示符应含 [iris]，实得: {stdout}"
        );
    }

    #[test]
    fn shell_prompt_has_iris_prefix_bash() {
        assert_shell_prompt_has_iris("/bin/bash");
    }

    #[test]
    fn shell_prompt_has_iris_prefix_sh() {
        assert_shell_prompt_has_iris("/bin/sh");
    }
}
