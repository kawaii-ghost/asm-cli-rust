#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_linux_native_syscall_trace_and_toggle() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let script = concat!(
        "section .rodata\n",
        "    msg db `ASj`\n",
        "section .bss\n",
        "    inbuf resb 16\n",
        "section .text\n",
        "mov rax, 1; mov rdi, 1; lea rsi, [rel msg]; mov rdx, 3; syscall\n",
        ":stdin `ok\\n`\n",
        "mov rax, 0; mov rdi, 0; lea rsi, [rel inbuf]; mov rdx, 16; syscall\n",
        ":trace off\n",
        "mov rax, 39; syscall\n",
        ":reset\n",
        ":trace\n",
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_asm-cli-rust"))
        .arg("--no-tui")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn asm-cli-rust binary");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write script");

    let output = child.wait_with_output().expect("wait for asm-cli-rust");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "process failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    assert!(
        stdout.contains("write(fd=STDOUT_FILENO, buf=0x")
            && stdout.contains("\"ASj\"")
            && stdout.contains("count=3) = 3"),
        "missing write syscall trace in stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("read(fd=STDIN_FILENO, buf=0x")
            && stdout.contains("\"ok\\n\"")
            && stdout.contains("count=16) = 3"),
        "missing read syscall trace in stdout:\n{}",
        stdout
    );
    assert!(
        !stdout.contains("getpid()"),
        "getpid should not be traced after ':trace off':\n{}",
        stdout
    );
    assert!(
        stdout.contains("[trace] currently OFF"),
        ":trace off should be preserved across :reset:\n{}",
        stdout
    );
}
