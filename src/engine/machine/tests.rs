use super::assemble::has_leading_colon_statement;
use super::simd::*;
use super::*;
use iced_x86::{Decoder, DecoderOptions};
use unicorn_engine::unicorn_const::Prot;

#[test]
fn test_x64_execution() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.set_sp(0x01300000).expect("set sp");
    m.set_fp(0x10000000).expect("set fp");
    m.mem_map(0, 0x20000000, Prot::ALL).expect("mem map");

    for insn in ["mov rax, 1", "add rax, 2", "push rax", "pop rbx"] {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }

    assert_eq!(m.reg_read_by_name("rax").unwrap(), 3);
    assert_eq!(m.reg_read_by_name("rbx").unwrap(), 3);
}

#[test]
fn test_x32_execution() {
    let mut m = Machine::new_from_arch("x32").expect("init x32");
    m.set_sp(0x01300000).expect("set sp");
    m.set_fp(0x10000000).expect("set fp");
    m.mem_map(0, 0x20000000, Prot::ALL).expect("mem map");

    for insn in ["mov eax, 1", "add eax, 2", "push eax", "pop ebx"] {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }

    assert_eq!(m.reg_read_by_name("eax").unwrap(), 3);
    assert_eq!(m.reg_read_by_name("ebx").unwrap(), 3);
}

#[test]
fn test_unsupported_arch() {
    assert!(matches!(
        Machine::new_from_arch("arm64"),
        Err(MachineError::Unsupported)
    ));
}

#[test]
fn test_default_intel_decimal_radix() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    assert_eq!(m.syntax_name(), "nasm");
    assert_eq!(
        m.asm("mov ecx, -11".to_string(), 0).unwrap().bytes,
        vec![0xb9, 0xf5, 0xff, 0xff, 0xff]
    );
    assert_eq!(
        m.asm("mov r8d, 13".to_string(), 0).unwrap().bytes,
        vec![0x41, 0xb8, 0x0d, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        m.asm("mov qword [rsp+32], rax".to_string(), 0)
            .unwrap()
            .bytes,
        vec![0x48, 0x89, 0x44, 0x24, 0x20]
    );
    assert_eq!(
        m.asm("mov eax, 0x10".to_string(), 0).unwrap().bytes,
        vec![0xb8, 0x10, 0x00, 0x00, 0x00]
    );

    m.set_syntax_by_name("intel").expect("switch to intel");
    assert_eq!(
        m.asm("mov ecx, -11".to_string(), 0).unwrap().bytes,
        vec![0xb9, 0xf5, 0xff, 0xff, 0xff]
    );
    assert_eq!(
        m.asm("mov qword ptr [rsp+32], rax".to_string(), 0)
            .unwrap()
            .bytes,
        vec![0x48, 0x89, 0x44, 0x24, 0x20]
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_x64_basic_and_teb_and_exports() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

    for insn in ["mov rax, 1", "add rax, 2", "push rax", "pop rbx"] {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 3);
    assert_eq!(m.reg_read_by_name("rbx").unwrap(), 3);

    // Verify real Windows TEB access via gs:[0x30]
    let teb_expected = match &m.engine {
        ExecutionEngine::Native(n) => n.teb_address().expect("teb"),
        _ => unreachable!(),
    };
    let encoded = m
        .asm(
            "mov rcx, 0x30; mov rax, qword gs:[rcx]".to_string(),
            m.code_address(),
        )
        .expect("assemble gs read");
    m.write_instruction(encoded.bytes);
    assert_eq!(m.reg_read_by_name("rax").unwrap(), teb_expected);

    // Verify exported Win32 API calls via trampoline: VirtualAlloc + VirtualFree
    let alloc_seq = [
        "sub rsp, 0x28",
        "xor rcx, rcx",    // lpAddress = NULL
        "mov rdx, 0x1000", // dwSize = 4096
        "mov r8d, 0x3000", // MEM_COMMIT | MEM_RESERVE
        "mov r9d, 0x04",   // PAGE_READWRITE
        "call VirtualAlloc",
        "add rsp, 0x28",
    ];
    for insn in alloc_seq {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }
    let allocated = m.reg_read_by_name("rax").unwrap();
    assert_ne!(allocated, 0, "VirtualAlloc should return non-null memory");

    let free_seq = [
        "sub rsp, 0x28",
        "mov rcx, rax",    // lpAddress
        "xor rdx, rdx",    // dwSize = 0
        "mov r8d, 0x8000", // MEM_RELEASE
        "call VirtualFree",
        "add rsp, 0x28",
    ];
    for insn in free_seq {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }
    assert_ne!(
        m.reg_read_by_name("rax").unwrap(),
        0,
        "VirtualFree should succeed (non-zero BOOL)"
    );

    // Verify QueryPerformanceCounter writes non-zero counter to stack slot
    let qpc_seq = [
        "sub rsp, 0x38",
        "lea rcx, [rsp+0x28]",
        "mov qword [rcx], 0",
        "call QueryPerformanceCounter",
        "mov rdx, qword [rsp+0x28]",
        "add rsp, 0x38",
    ];
    for insn in qpc_seq {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }
    assert_ne!(m.reg_read_by_name("rax").unwrap(), 0);
    assert_ne!(m.reg_read_by_name("rdx").unwrap(), 0);

    // Verify GetStdHandle(-11) + WriteFile("AB\n") captured via child stdout pipe
    let print_seq = [
        "sub rsp, 0x48",
        "mov ecx, 0xfffffff5", // STD_OUTPUT_HANDLE = -11
        "call GetStdHandle",
        "mov rcx, rax",
        "mov dword [rsp+0x30], 0x000a4241", // "AB\n\0"
        "lea rdx, [rsp+0x30]",
        "mov r8d, 3",
        "lea r9, [rsp+0x38]",
        "mov qword [rsp+0x20], 0",
        "call WriteFile",
        "add rsp, 0x48",
    ];
    for insn in print_seq {
        let encoded = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.write_instruction(encoded.bytes);
    }
    assert_ne!(m.reg_read_by_name("rax").unwrap(), 0);
    assert_eq!(m.drain_child_output(), b"AB\n");
}

#[cfg(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64")
))]
#[test]
fn test_native_x32_unsupported() {
    assert!(matches!(
        Machine::new_from_arch_with_backend("x32", Backend::Native),
        Err(MachineError::Unsupported)
    ));
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_nasm_rodata_bss_utf16_and_readonly_protection() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

    m.apply_directive("section .rdata").unwrap();
    m.apply_directive(r#"msg db `Hello, world!\n\0`"#).unwrap();
    m.apply_directive("msg_len equ $ - msg - 1").unwrap();
    let wmsg = m.apply_directive(r#"wmsg dw __utf16__(`Hi\0`)"#).unwrap();
    let wmsg_addr = match wmsg {
        DirectiveOutcome::AllocatedData { address, .. } => address,
        _ => panic!("expected AllocatedData"),
    };
    assert_eq!(m.read_mem(wmsg_addr, 6).unwrap(), b"H\0i\0\0\0");

    m.apply_directive("section .bss").unwrap();
    let bss = m.apply_directive("written resq 1").unwrap();
    let written_addr = match bss {
        DirectiveOutcome::ReservedBss { address, .. } => address,
        _ => panic!("expected ReservedBss"),
    };

    m.apply_directive("section .text").unwrap();
    let cmd = "sub rsp, 40; mov ecx, -11; call GetStdHandle; mov rcx, rax; lea rdx, [rel msg]; mov r8d, msg_len; lea r9, [rel written]; mov qword [rsp+32], NULL; call WriteFile; add rsp, 40";
    let encoded = m.asm(cmd.to_string(), m.code_address()).expect("assemble");
    m.execute_instruction(encoded.bytes).expect("execute");

    assert_eq!(m.drain_child_output(), b"Hello, world!\n");
    let written_bytes = m.read_mem(written_addr, 4).unwrap();
    assert_eq!(u32::from_le_bytes(written_bytes.try_into().unwrap()), 14);

    // Verify .rdata is genuinely PAGE_READONLY (writing triggers ACCESS_VIOLATION 0xc0000005)
    let bad = m
        .asm("mov byte [rel msg], 0x41".to_string(), m.code_address())
        .expect("assemble ro write");
    let err = m
        .execute_instruction(bad.bytes)
        .expect_err("write to .rdata must fault");
    assert!(
        err.contains("c0000005"),
        "expected ACCESS_VIOLATION (0xc0000005), got: {}",
        err
    );

    // Verify child recovers cleanly after the fault
    let ok_insn = m
        .asm("mov rax, 0x42".to_string(), m.code_address())
        .expect("assemble recovery");
    m.execute_instruction(ok_insn.bytes).expect("recover");
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 0x42);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_python_style_functions_loops_and_forward_jumps() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native).expect("init native");

    // 1. Function block ending with `ret`: stored in .text, not executed yet
    let def_res = m
        .run_text_block(&[
            "add_two:".to_string(),
            "add rax, 2".to_string(),
            "ret".to_string(),
        ])
        .expect("define add_two");
    assert!(matches!(
        def_res,
        BlockResult::DefinedFunction { ref name, .. } if name == "add_two"
    ));
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 0);

    // Call `add_two` twice from subsequent instructions
    for insn in ["mov rax, 10", "call add_two", "call add_two"] {
        let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.execute_instruction(enc.bytes).expect("exec");
    }
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 14);

    // 2. Loop block (no `ret`): runs immediately
    let setup = m
        .asm("mov rcx, 5; xor rax, rax".to_string(), m.code_address())
        .expect("setup");
    m.execute_instruction(setup.bytes).expect("exec setup");
    let loop_res = m
        .run_text_block(&[
            "loop_start:".to_string(),
            "add rax, rcx".to_string(),
            "dec rcx".to_string(),
            "jnz loop_start".to_string(),
        ])
        .expect("run loop");
    assert!(matches!(
        loop_res,
        BlockResult::Executed {
            exec_error: None,
            ..
        }
    ));
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);
    assert_eq!(m.reg_read_by_name("rcx").unwrap(), 0);

    // 3. Forward jump block using `\` continuation
    let fwd_res = m
        .run_text_block(&[
            "cmp rax, 15 \\".to_string(),
            "je is_fifteen".to_string(),
            "mov rbx, 1".to_string(),
            "jmp done".to_string(),
            "is_fifteen:".to_string(),
            "mov rbx, 99".to_string(),
            "done:".to_string(),
            "nop".to_string(),
        ])
        .expect("run forward jump");
    assert!(matches!(
        fwd_res,
        BlockResult::Executed {
            exec_error: None,
            ..
        }
    ));
    assert_eq!(m.reg_read_by_name("rbx").unwrap(), 99);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_stdin_readfile_and_echo() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    m.apply_directive("section .bss").unwrap();
    let buf_addr = match m.apply_directive("buf resb 64").unwrap() {
        DirectiveOutcome::ReservedBss { address, .. } => address,
        other => panic!("unexpected outcome: {:?}", other),
    };
    m.apply_directive("nread resq 1").unwrap();
    m.apply_directive("nwritten resq 1").unwrap();
    m.apply_directive("section .text").unwrap();

    let payload = b"Halo dari stdin!\n";
    let queued = m.write_child_stdin(payload).expect("write child stdin");
    assert_eq!(queued, payload.len());

    let script = [
        "sub rsp, 40",
        "mov ecx, -10",
        "call GetStdHandle",
        "mov rcx, rax",
        "lea rdx, [rel buf]",
        "mov r8d, 64",
        "lea r9, [rel nread]",
        "mov qword [rsp+32], NULL",
        "call ReadFile",
        "mov r12, rax",
        "mov ecx, -11",
        "call GetStdHandle",
        "mov rcx, rax",
        "lea rdx, [rel buf]",
        "lea rax, [rel nread]",
        "mov r8d, dword [rax]",
        "mov r13d, r8d",
        "lea r9, [rel nwritten]",
        "mov qword [rsp+32], NULL",
        "call WriteFile",
        "add rsp, 40",
    ];
    for insn in script {
        let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.execute_instruction(enc.bytes).expect("exec");
    }

    assert_eq!(m.reg_read_by_name("r12").unwrap(), 1);
    assert_eq!(m.reg_read_by_name("r13").unwrap() as usize, payload.len());
    let mem = m.read_mem(buf_addr, payload.len()).expect("read buf");
    assert_eq!(mem, payload);
    let out = m.drain_child_output();
    assert_eq!(out, payload);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_async_poll_live_stdin_and_interrupt() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    m.apply_directive("section .bss").unwrap();
    let buf_addr = match m.apply_directive("buf resb 64").unwrap() {
        DirectiveOutcome::ReservedBss { address, .. } => address,
        other => panic!("unexpected outcome: {:?}", other),
    };
    m.apply_directive("nread resq 1").unwrap();
    m.apply_directive("section .text").unwrap();

    // Set up ReadFile(STD_INPUT_HANDLE, buf, 64, &nread, NULL) WITHOUT pre-queuing stdin
    for insn in [
        "sub rsp, 40",
        "mov ecx, -10",
        "call GetStdHandle",
        "mov rcx, rax",
        "lea rdx, [rel buf]",
        "mov r8d, 64",
        "lea r9, [rel nread]",
        "mov qword [rsp+32], NULL",
    ] {
        let enc = m.asm(insn.to_string(), m.code_address()).expect("assemble");
        m.execute_instruction(enc.bytes).expect("exec setup");
    }

    // Start `call ReadFile` asynchronously -> child blocks waiting for live stdin!
    let call_read = m
        .asm("call ReadFile".to_string(), m.code_address())
        .expect("assemble ReadFile");
    let handle = match m.start_execute_instruction(call_read.bytes) {
        StartExecResult::Running(h) => h,
        StartExecResult::Immediate(res) => {
            panic!(
                "expected ReadFile to block waiting for stdin, got {:?}",
                res
            )
        }
    };
    assert_eq!(m.poll_execution(&handle, 10), ExecPoll::Running);

    // Now send live stdin while child is blocked inside ReadFile!
    let live_input = b"Live input!\n";
    m.write_child_stdin(live_input).expect("send live stdin");
    let mut finished = None;
    for _ in 0..50 {
        if let ExecPoll::Finished(res) = m.poll_execution(&handle, 20) {
            finished = Some(res);
            break;
        }
    }
    assert_eq!(finished, Some(Ok(())));
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 1);
    assert_eq!(
        m.read_mem(buf_addr, live_input.len()).expect("read buf"),
        live_input
    );

    let cleanup = m
        .asm("add rsp, 40".to_string(), m.code_address())
        .expect("assemble cleanup");
    m.execute_instruction(cleanup.bytes).expect("cleanup");

    // Test live Ctrl-C interrupt on an infinite loop + recovery
    let loop_handle = match m
        .start_text_block(&["inf_loop:".to_string(), "jmp inf_loop".to_string()])
        .expect("start inf_loop")
    {
        StartBlockResult::Running { handle, .. } => handle,
        _ => panic!("expected infinite loop to stay Running"),
    };
    assert_eq!(m.poll_execution(&loop_handle, 10), ExecPoll::Running);
    m.interrupt_execution(&loop_handle);

    // Verify child recovers cleanly after interrupt
    let recover = m
        .asm("mov rax, 42".to_string(), m.code_address())
        .expect("assemble recovery");
    m.execute_instruction(recover.bytes)
        .expect("execute after interrupt");
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 42);
}

#[test]
fn test_asm_verified_rejects_zero_byte_and_decodes_roundtrip() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    let addr = 0x1000;

    // Default NASM mode forbids `ptr` and accepts `mov qword [rsp+32], 0`.
    let err_nasm_ptr = m
        .asm_verified("mov qword ptr [rsp+32], 0", addr)
        .unwrap_err();
    assert!(
        err_nasm_ptr.contains("ptr") || err_nasm_ptr.contains("invalid"),
        "unexpected error: {}",
        err_nasm_ptr
    );

    let ok1 = m
        .asm_verified("mov qword [rsp+32], 0", addr)
        .expect("valid NASM qword mov");
    assert!(!ok1.bytes.is_empty());
    assert!(ok1.disassembly.to_ascii_lowercase().contains("mov"));
    assert!(ok1.warning.is_none());

    let ok2 = m.asm_verified("mov ecx, -10", addr).expect("mov ecx, -10");
    assert_eq!(ok2.hex, "b9f6ffffff");
    assert!(ok2.disassembly.to_ascii_lowercase().contains("mov ecx"));
    assert!(ok2.warning.is_none());

    // Intel mode rejects missing `ptr` that Keystone silently encodes as 0 bytes.
    m.set_syntax_by_name("intel").expect("switch to intel");
    let err1 = m.asm_verified("mov qword 32[rsp], 0", addr).unwrap_err();
    assert!(err1.contains("0 bytes"), "unexpected error: {}", err1);
    let err2 = m.asm_verified("mov qword [rsp+32], 0", addr).unwrap_err();
    assert!(err2.contains("0 bytes"), "unexpected error: {}", err2);
}

#[test]
fn test_flags_include_if_tf_ac() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    let snap = m.capture_registers();
    let names: Vec<&str> = snap.flags.iter().map(|f| f.name).collect();
    assert!(names.contains(&"if"));
    assert!(names.contains(&"tf"));
    assert!(names.contains(&"ac"));
}

#[test]
fn test_undo_and_reset_unicorn() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    for insn in ["mov rax, 10", "push rax", "add rax, 5"] {
        m.push_undo_snapshot();
        let v = m.asm_verified(insn, m.code_address()).expect("assemble");
        m.execute_instruction(v.bytes).expect("exec");
    }
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);
    assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000 - 8);

    assert_eq!(m.undo().unwrap(), 2);
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);
    assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000 - 8);

    assert_eq!(m.undo().unwrap(), 1);
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);
    assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000);

    m.reset().expect("reset unicorn");
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 0);
    assert_eq!(m.reg_read_by_name("rsp").unwrap(), 0x01300000);
    assert!(m.undo().is_err());
}

#[test]
fn test_mem_dump_disasm_reg_and_annotate() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    m.apply_directive("section .rdata").unwrap();
    let msg_addr = match m.apply_directive(r#"msg db "Hello", 0"#).unwrap() {
        DirectiveOutcome::AllocatedData { address, .. } => address,
        other => panic!("unexpected outcome: {:?}", other),
    };
    m.apply_directive("section .text").unwrap();

    m.reg_write_by_name("rax", 0x1234).unwrap();
    assert_eq!(m.resolve_expr_u64("rax").unwrap(), 0x1234);
    assert_eq!(m.resolve_expr_u64("msg").unwrap(), msg_addr);
    assert_eq!(m.resolve_expr_u64("0x40").unwrap(), 64);
    assert_eq!(m.resolve_expr_u64("-1").unwrap(), u64::MAX);

    assert_eq!(m.annotate_address(msg_addr).as_deref(), Some("msg"));
    assert_eq!(m.annotate_address(msg_addr + 2).as_deref(), Some("msg+0x2"));
    assert_eq!(m.annotate_address(0x01300000).as_deref(), Some("[stack]"));

    let dump = m.format_mem_dump(msg_addr, 16).unwrap();
    assert!(dump.len() >= 2);
    assert!(dump[1].contains("Hello"));

    let enc = m.asm_verified("mov rax, 42", m.code_address()).unwrap();
    m.write_code_at(0, &enc.bytes).unwrap();
    let dis = m.format_disasm(m.code_address(), 2).unwrap();
    assert!(!dis.is_empty());
    assert!(dis[0].to_ascii_lowercase().contains("mov rax"));
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_undo_and_reset() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    m.apply_directive("section .data").unwrap();
    let val_addr = match m.apply_directive("val dq 100").unwrap() {
        DirectiveOutcome::AllocatedData { address, .. } => address,
        other => panic!("unexpected outcome: {:?}", other),
    };
    m.apply_directive("section .text").unwrap();

    m.push_undo_snapshot();
    for insn in ["lea rax, [rel val]", "mov qword [rax], 999", "mov rbx, 55"] {
        let enc = m.asm_verified(insn, m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
    }
    assert_eq!(m.reg_read_by_name("rbx").unwrap(), 55);
    assert_eq!(
        u64::from_le_bytes(m.read_mem(val_addr, 8).unwrap().try_into().unwrap()),
        999
    );

    assert_eq!(m.undo().unwrap(), 0);
    assert_eq!(m.reg_read_by_name("rbx").unwrap(), 0);
    assert_eq!(
        u64::from_le_bytes(m.read_mem(val_addr, 8).unwrap().try_into().unwrap()),
        100
    );

    m.reset().expect("reset native win64 child");
    let enc = m.asm_verified("mov rax, 77", m.code_address()).unwrap();
    m.execute_instruction(enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 77);
}

#[test]
fn test_unicorn_xmm_sse_and_undo() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let init_snap = m.capture_xmm();
    assert_eq!(init_snap.regs.len(), 16);
    assert_eq!(init_snap.regs[0].value, 0);

    m.push_undo_snapshot();
    for insn in [
        "mov rax, 0x1122334455667788",
        "movq xmm0, rax",
        "punpcklqdq xmm0, xmm0",
        "paddq xmm0, xmm0",
    ] {
        let enc = m.asm_verified(insn, m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
    }

    let after = m.capture_xmm();
    let expected = 0x2244_6688_aacc_ef10_2244_6688_aacc_ef10_u128;
    assert_eq!(after.regs[0].value, expected);
    assert!(after.regs[0].changed);

    m.write_reg_from_str("xmm1", "0x0123456789abcdef_fedcba9876543210")
        .unwrap();
    let after_write = m.capture_xmm();
    assert_eq!(
        after_write.regs[1].value,
        0x0123456789abcdef_fedcba9876543210u128
    );

    m.undo().unwrap();
    let undone = m.capture_xmm();
    assert_eq!(undone.regs[0].value, 0);
    assert_eq!(undone.regs[1].value, 0);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_xmm_sse_and_undo() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    let _ = m.capture_xmm();
    m.push_undo_snapshot();
    for insn in [
        "mov rax, 0x1122334455667788",
        "movq xmm0, rax",
        "punpcklqdq xmm0, xmm0",
        "paddq xmm0, xmm0",
    ] {
        let enc = m.asm_verified(insn, m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
    }

    let after = m.capture_xmm();
    assert_eq!(
        after.regs[0].value,
        0x2244_6688_aacc_ef10_2244_6688_aacc_ef10_u128
    );
    assert!(after.regs[0].changed);

    m.write_reg_from_str("xmm2", "0xdeadbeefcafebabe_0102030405060708")
        .unwrap();
    let after_write = m.capture_xmm();
    assert_eq!(
        after_write.regs[2].value,
        0xdeadbeefcafebabe_0102030405060708u128
    );

    m.undo().unwrap();
    let undone = m.capture_xmm();
    assert_eq!(undone.regs[0].value, 0);
    assert_eq!(undone.regs[2].value, 0);
}

#[test]
fn test_leading_colon_does_not_hang_keystone() {
    let m = Machine::new_from_arch("x64").expect("init x64");
    assert!(m.asm(":ymm".to_string(), m.code_address()).is_err());
    assert!(m.asm_verified(":ymm", m.code_address()).is_err());
    assert!(m.asm_verified("nop; :bad", m.code_address()).is_err());
}

#[test]
fn test_native_simd_capability_guard() {
    let m = Machine::new_from_arch("x64").expect("init x64");
    let sse_bytes = m
        .asm("addps xmm0, xmm1".to_string(), 0)
        .expect("assemble sse")
        .bytes;
    let avx_bytes = m
        .asm("vaddps ymm0, ymm1, ymm2".to_string(), 0)
        .expect("assemble avx")
        .bytes;
    let avx512_bytes = m
        .asm("vaddps zmm0, zmm1, zmm2".to_string(), 0)
        .expect("assemble avx512")
        .bytes;

    let decode_one = |bytes: &[u8]| {
        let mut dec = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
        let instr = dec.decode();
        assert!(!instr.is_invalid());
        instr
    };
    let sse_instr = decode_one(&sse_bytes);
    let avx_instr = decode_one(&avx_bytes);
    let avx512_instr = decode_one(&avx512_bytes);

    let v2 = HostSimdSupport {
        avx: false,
        avx512: false,
    };
    let v3 = HostSimdSupport {
        avx: true,
        avx512: false,
    };
    let v4 = HostSimdSupport {
        avx: true,
        avx512: true,
    };

    assert!(check_native_simd_support(&sse_instr, v2).is_ok());
    assert!(check_native_simd_support(&avx_instr, v2).is_err());
    assert!(check_native_simd_support(&avx512_instr, v2).is_err());

    assert!(check_native_simd_support(&sse_instr, v3).is_ok());
    assert!(check_native_simd_support(&avx_instr, v3).is_ok());
    assert!(check_native_simd_support(&avx512_instr, v3).is_err());

    assert!(check_native_simd_support(&sse_instr, v4).is_ok());
    assert!(check_native_simd_support(&avx_instr, v4).is_ok());
    assert!(check_native_simd_support(&avx512_instr, v4).is_ok());
}

#[test]
fn test_unicorn_ymm_zmm_and_undo() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let _ = m.capture_ymm();
    let _ = m.capture_zmm();
    m.push_undo_snapshot();

    let ymm_hex = "0x11112222333344445555666677778888_9999aaaabbbbccccddddeeeeffff0001";
    m.write_reg_from_str("ymm0", ymm_hex).unwrap();
    let ymm_snap = m.capture_ymm();
    assert_eq!(format_vec_hex(&ymm_snap.regs[0].value), ymm_hex);
    assert!(ymm_snap.regs[0].changed);

    let zmm_hex = "0x0102030405060708090a0b0c0d0e0f10_1112131415161718191a1b1c1d1e1f20_2122232425262728292a2b2c2d2e2f30_3132333435363738393a3b3c3d3e3f40";
    m.write_reg_from_str("zmm16", zmm_hex).unwrap();
    let zmm_snap = m.capture_zmm();
    assert_eq!(format_vec_hex(&zmm_snap.regs[16].value), zmm_hex);
    assert!(zmm_snap.regs[16].changed);

    m.undo().unwrap();
    let undone_zmm = m.capture_zmm();
    assert_eq!(undone_zmm.regs[0].value, [0u8; 64]);
    assert_eq!(undone_zmm.regs[16].value, [0u8; 64]);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_ymm_avx_and_undo() {
    if !HostSimdSupport::detect().avx {
        return;
    }
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    let _ = m.capture_ymm();
    m.push_undo_snapshot();
    for insn in [
        "mov rax, 0x1122334455667788",
        "vmovq xmm0, rax",
        "vpbroadcastq ymm0, xmm0",
        "vpaddq ymm0, ymm0, ymm0",
    ] {
        let enc = m.asm_verified(insn, m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
    }

    let after = m.capture_ymm();
    assert_eq!(
        format_vec_hex(&after.regs[0].value),
        "0x22446688aaccef1022446688aaccef10_22446688aaccef1022446688aaccef10"
    );
    assert!(after.regs[0].changed);

    let custom = "0xdeadbeefcafebabe0102030405060708_fedcba98765432101122334455667788";
    m.write_reg_from_str("ymm1", custom).unwrap();
    let after_write = m.capture_ymm();
    assert_eq!(format_vec_hex(&after_write.regs[1].value), custom);

    m.undo().unwrap();
    let undone = m.capture_ymm();
    assert_eq!(undone.regs[0].value, [0u8; 32]);
    assert_eq!(undone.regs[1].value, [0u8; 32]);
}

#[test]
fn test_syntax_switch_roundtrip() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    assert_eq!(m.syntax_name(), "nasm");
    m.set_syntax_by_name("att").expect("switch to att");
    assert_eq!(m.syntax_name(), "att");

    let att_dec = m.asm_verified("movq $10, %rax", m.code_address()).unwrap();
    m.execute_instruction(att_dec.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);

    let att_enc = m
        .asm_verified("movq $0x2a, %rax", m.code_address())
        .unwrap();
    m.execute_instruction(att_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 42);

    m.set_syntax_by_name("intel").expect("switch to intel");
    assert_eq!(m.syntax_name(), "intel");
    let intel_enc = m.asm_verified("mov rax, 10", m.code_address()).unwrap();
    m.execute_instruction(intel_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);

    m.set_syntax_by_name("nasm").expect("switch back to nasm");
    assert_eq!(m.syntax_name(), "nasm");
    let nasm_enc = m
        .asm_verified("mov rax, 10; add rax, 5", m.code_address())
        .unwrap();
    m.execute_instruction(nasm_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);

    assert!(m.set_syntax_by_name("invalid_syntax").is_err());
}

#[test]
fn test_non_intel_radix_guard() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");
    let addr = m.code_address();

    // End-to-end auto-decimal rewriting across supported non-Intel syntaxes.
    for (syntax, insn) in [
        ("att", "movq $10, %rax"),
        ("gas", "movq $10, %rax"),
        ("nasm", "mov rax, 10"),
    ] {
        m.set_syntax_by_name(syntax).unwrap();
        let enc = m.asm_verified(insn, addr).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
        assert_eq!(
            m.reg_read_by_name("rax").unwrap(),
            10,
            "syntax {} should encode decimal 10",
            syntax
        );
    }

    // Keystone's ks_option does not implement KS_OPT_SYNTAX_MASM (returns KS_ERR_OPT_INVALID).
    assert!(m.set_syntax_by_name("masm").is_err());

    for (syntax, insn) in [("att", "movl $-11, %eax"), ("nasm", "mov eax, -11")] {
        m.set_syntax_by_name(syntax).unwrap();
        let enc = m.asm_verified(insn, addr).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
        assert_eq!(
            m.reg_read_by_name("rax").unwrap(),
            (-11i32 as u32) as u64,
            "syntax {} should encode decimal -11",
            syntax
        );
    }

    m.set_syntax_by_name("nasm").unwrap();
    let displ_enc = m.asm_verified("lea rax, [rsp+16]", addr).unwrap();
    assert!(
        displ_enc.disassembly.contains("10h"),
        "expected [rsp+10h] (decimal 16), got: {}",
        displ_enc.disassembly
    );

    let hex_enc = m.asm_verified("mov rax, 0x0a", addr).unwrap();
    m.execute_instruction(hex_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);

    // Note: Keystone's AsmLexer ignores `[hH]` suffixes when defaultRadix == 16, so use `0x..`.
    m.asm_verified("shl eax, 1", addr).unwrap();
    m.asm_verified("mov r10, 10", addr).unwrap();
    m.asm_verified("mov rax, 9", addr).unwrap();

    let multi_enc = m.asm_verified("mov rax, 10; add rax, 20", addr).unwrap();
    m.execute_instruction(multi_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 30);

    // Layer 2 safety net: verify iced-x86 radix trap still catches poisoned hex values directly.
    let err_pos = super::assemble::check_non_intel_radix_trap("mov rax, 10", &[(0x10, 64)], "nasm")
        .unwrap_err();
    assert!(
        err_pos.contains("Keystone parsed 10 as 0x10") && err_pos.contains("0x0A"),
        "unexpected error: {}",
        err_pos
    );
    let err_neg = super::assemble::check_non_intel_radix_trap(
        "mov eax, -11",
        &[((-0x11i64) as u64, 32)],
        "nasm",
    )
    .unwrap_err();
    assert!(
        err_neg.contains("Keystone parsed -11 as -0x11") && err_neg.contains("-0x0B"),
        "unexpected error: {}",
        err_neg
    );
    let err_displ =
        super::assemble::check_non_intel_radix_trap("lea rax, [rsp+16]", &[(0x16, 8)], "nasm")
            .unwrap_err();
    assert!(
        err_displ.contains("Keystone parsed 16 as 0x16") && err_displ.contains("0x10"),
        "unexpected error: {}",
        err_displ
    );

    m.set_syntax_by_name("intel").unwrap();
    let intel_enc = m.asm_verified("mov rax, 10", addr).unwrap();
    m.execute_instruction(intel_enc.bytes).unwrap();
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 10);
}

#[test]
fn test_watch_expression_direct_and_deref() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    m.apply_directive("section .data").unwrap();
    let val_addr = match m.apply_directive("val dq 0x1234").unwrap() {
        DirectiveOutcome::AllocatedData { address, .. } => address,
        other => panic!("unexpected outcome: {:?}", other),
    };
    m.apply_directive("section .text").unwrap();
    m.reg_write_by_name("rax", 0x99).unwrap();
    m.reg_write_by_name("rbx", val_addr).unwrap();

    let (v_rax, s_rax) = m.evaluate_watch_expr("rax").unwrap();
    assert_eq!(v_rax, 0x99);
    assert!(s_rax.contains("0x0000000000000099"));

    let (v_sym, s_sym) = m.evaluate_watch_expr("val").unwrap();
    assert_eq!(v_sym, val_addr);
    assert!(s_sym.contains("val"));

    let (v_deref, _) = m.evaluate_watch_expr("[val]").unwrap();
    assert_eq!(v_deref, 0x1234);

    let (v_star, _) = m.evaluate_watch_expr("*rbx").unwrap();
    assert_eq!(v_star, 0x1234);

    assert!(m.evaluate_watch_expr("").is_err());
    assert!(m.evaluate_watch_expr("   ").is_err());
    assert!(m.evaluate_watch_expr("nonexistent_sym").is_err());
    assert!(m.evaluate_watch_expr("[0xdeadbeef_deadbeef]").is_err());
}

#[test]
fn test_parser_fuzz_edge_cases() {
    let mut m = Machine::new_from_arch("x64").expect("init x64");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let huge = "A".repeat(2048);
    let huge_hex = format!("0x{}", "f".repeat(300));
    let cases = [
        "",
        "   ",
        "\t\r\n",
        ":",
        ":::",
        ":xmm",
        ":stdin",
        ":stdin \"unterminated",
        ":stdin `\\xZZ`",
        "0x",
        "0xZZZ",
        "-",
        "--1",
        "[]",
        "[",
        "*",
        "🚀🔥日本語",
        "mov rax, ; :bad",
        "db \"unterminated",
        "resb -1",
        "times 999999999 db 0",
        "foo equ 1 / 0",
        huge.as_str(),
        huge_hex.as_str(),
    ];

    for c in cases {
        let _ = m.resolve_expr_u64(c);
        let _ = m.evaluate_watch_expr(c);
        let _ = parse_vec_literal::<32>(c);
        let _ = parse_vec_literal::<64>(c);
        let _ = has_leading_colon_statement(c);
        let _ = m.apply_directive(c);
        let _ = m.write_reg_from_str(c, c);
        let _ = crate::engine::statics::parse_stdin_command(c);
    }
}

#[test]
fn test_unicorn_error_and_pc_warning() {
    let mut m = Machine::new_from_arch("x32").expect("init x32");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let unmapped = m
        .asm_verified("mov eax, dword [0x70000000]", m.code_address())
        .unwrap();
    let err = m.execute_instruction(unmapped.bytes).unwrap_err();
    assert!(err.contains("unicorn emulation error"));

    // `jmp $` (EB FE): exceeds Unicorn's 1000-instruction step budget without faulting.
    assert!(m.execute_instruction(vec![0xeb, 0xfe]).is_ok());
    assert!(m.take_exec_warning().is_some());
}

#[test]
fn test_keystone_friendly_error_and_multi_stmt_mnemonic() {
    let m = Machine::new_from_arch("x64").expect("init x64");
    let err_op = m
        .asm_verified("mov rax, qword [rsp+], 1", m.code_address())
        .unwrap_err();
    assert!(err_op.contains("operand") || err_op.contains("brackets"));

    let err_sym = m
        .asm_verified("mov rax, undefined_symbol_xyz", m.code_address())
        .unwrap_err();
    assert!(err_sym.contains("symbol") || err_sym.contains("ASM_SYMBOL_MISSING"));

    let err_mn = m
        .asm_verified("definitely_not_an_insn rax, 1", m.code_address())
        .unwrap_err();
    assert!(err_mn.contains("mnemonic") || err_mn.contains("ASM_MNEMONICFAIL"));

    let multi = m
        .asm_verified("mov rax, 1; add rax, 2", m.code_address())
        .unwrap();
    assert!(multi.warning.is_none());
}

#[test]
fn test_intel_radix_immune_to_keystone_heap_reuse() {
    for _ in 0..20 {
        {
            let mut dirty = Machine::new_from_arch("x64").expect("init dirty x64");
            dirty.set_syntax_by_name("att").expect("switch to att");
            let _ = dirty.asm_verified("movq $0x10, %rax", 0);
        }
        let mut fresh = Machine::new_from_arch("x64").expect("init fresh x64");
        fresh.set_syntax_by_name("intel").expect("switch to intel");
        fresh
            .configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
            .expect("configure unicorn");
        let v = fresh
            .asm_verified("mov rax, 10", fresh.code_address())
            .expect("assemble decimal 10 in intel");
        fresh.execute_instruction(v.bytes).expect("exec");
        assert_eq!(fresh.reg_read_by_name("rax").unwrap(), 10);
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_exit_process_with_standard_prologue() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    // Native x64 starts at function-entry alignment (RSP % 16 == 8, like entering `main`).
    let rsp0 = m.reg_read_by_name("rsp").unwrap();
    let rbp0 = m.reg_read_by_name("rbp").unwrap();
    assert_eq!(rsp0 % 16, 8);
    assert_eq!(rbp0 % 16, 0);

    // Compiler-style prologue (`sub rsp, 40`) aligns RSP to 16 bytes before `call ExitProcess`,
    // avoiding `#GP` / `0xc0000005` on `movdqa [rbp], xmm0` inside `kernelbase.dll`.
    let enc = m
        .asm_verified(
            "sub rsp, 40; xor ecx, ecx; call ExitProcess",
            m.code_address(),
        )
        .expect("assemble ExitProcess sequence");
    let err = m.execute_instruction(enc.bytes).unwrap_err();
    assert!(
        err.contains("child process exited with code 0"),
        "expected clean exit code 0, got: {}",
        err
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_top_level_ret_exits_with_eax() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    let enc = m
        .asm_verified("mov eax, 42; ret", m.code_address())
        .expect("assemble top-level ret");
    let err = m.execute_instruction(enc.bytes).unwrap_err();
    assert!(
        err.contains("child process exited with code 42") && err.contains(":reset"),
        "expected clean exit code 42 with :reset hint via top-level ret, got: {}",
        err
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_named_cpu_exceptions() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");

    let av_enc = m
        .asm_verified("mov rax, qword [0]", m.code_address())
        .expect("assemble null deref");
    let av_err = m.execute_instruction(av_enc.bytes).unwrap_err();
    assert!(
        av_err.contains("ACCESS_VIOLATION")
            && av_err.contains("0xc0000005")
            && av_err.contains("read at 0x0000000000000000"),
        "unexpected AV error: {}",
        av_err
    );

    let div_enc = m
        .asm_verified(
            "xor edx, edx; xor eax, eax; xor ecx, ecx; div ecx",
            m.code_address(),
        )
        .expect("assemble div by zero");
    let div_err = m.execute_instruction(div_enc.bytes).unwrap_err();
    assert!(
        div_err.contains("INT_DIVIDE_BY_ZERO (#DE)") && div_err.contains("0xc0000094"),
        "unexpected div0 error: {}",
        div_err
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_native_win_api_call_trace_entry_return_and_toggle() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");
    assert!(m.trace_enabled());

    m.apply_directive("section .rdata").unwrap();
    m.apply_directive("msg db `ASj`").unwrap();
    m.apply_directive("section .bss").unwrap();
    m.apply_directive("inbuf resb 32").unwrap();
    m.apply_directive("io_cnt resd 1").unwrap();
    m.apply_directive("section .text").unwrap();

    // 1. Single-instruction `call GetStdHandle` where ret_addr == expected_bp.
    for ins in ["sub rsp, 40", "mov ecx, -11", "call GetStdHandle"] {
        let enc = m.asm_verified(ins, m.code_address()).unwrap();
        m.execute_instruction(enc.bytes).unwrap();
    }
    let traces1 = m.drain_traces();
    assert_eq!(traces1.len(), 1, "expected 1 trace, got: {:?}", traces1);
    assert!(
        traces1[0].starts_with("GetStdHandle(nStdHandle=STD_OUTPUT_HANDLE) = 0x"),
        "unexpected GetStdHandle trace: {}",
        traces1[0]
    );

    // 2. Multi-instruction block calling WriteFile (ret_addr != expected_bp) with buffer + [written] preview.
    let write_block = vec![
        "do_write:".to_string(),
        "    mov rcx, rax".to_string(),
        "    lea rdx, [rel msg]".to_string(),
        "    mov r8d, 3".to_string(),
        "    lea r9, [rel io_cnt]".to_string(),
        "    mov qword [rsp+32], 0".to_string(),
        "    call WriteFile".to_string(),
        "    add rsp, 40".to_string(),
    ];
    let res = m.run_text_block(&write_block).unwrap();
    match res {
        BlockResult::Executed { exec_error, .. } => assert!(exec_error.is_none()),
        _ => panic!("expected executed block"),
    }
    let traces2 = m.drain_traces();
    assert_eq!(
        traces2.len(),
        1,
        "expected 1 WriteFile trace, got: {:?}",
        traces2
    );
    assert!(
        traces2[0].contains("WriteFile(hFile=0x")
            && traces2[0].contains("\"ASj\"")
            && traces2[0].contains("nBytes=3")
            && traces2[0].contains("[3]")
            && traces2[0].contains("lpOverlapped=NULL) = 1"),
        "unexpected WriteFile trace: {}",
        traces2[0]
    );

    // 3. ReadFile trace captures newly read stdin bytes on return.
    m.write_child_stdin(b"hi!\n").unwrap();
    let read_block = vec![
        "do_read:".to_string(),
        "    sub rsp, 40".to_string(),
        "    mov ecx, -10".to_string(),
        "    call GetStdHandle".to_string(),
        "    mov rcx, rax".to_string(),
        "    lea rdx, [rel inbuf]".to_string(),
        "    mov r8d, 32".to_string(),
        "    lea r9, [rel io_cnt]".to_string(),
        "    mov qword [rsp+32], 0".to_string(),
        "    call ReadFile".to_string(),
        "    add rsp, 40".to_string(),
    ];
    let res_read = m.run_text_block(&read_block).unwrap();
    match res_read {
        BlockResult::Executed { exec_error, .. } => assert!(exec_error.is_none()),
        _ => panic!("expected executed block"),
    }
    let traces3 = m.drain_traces();
    assert_eq!(traces3.len(), 2, "expected 2 traces, got: {:?}", traces3);
    assert!(
        traces3[0].starts_with("GetStdHandle(nStdHandle=STD_INPUT_HANDLE) = 0x"),
        "unexpected stdin GetStdHandle trace: {}",
        traces3[0]
    );
    assert!(
        traces3[1].contains("ReadFile(hFile=0x")
            && traces3[1].contains("\"hi!\\n\"")
            && traces3[1].contains("[4]")
            && traces3[1].ends_with(") = 1"),
        "unexpected ReadFile trace: {}",
        traces3[1]
    );

    // 4. Disable tracing -> calls still work with 0 traces emitted; preserved across :reset.
    m.set_trace_enabled(false).unwrap();
    assert!(!m.trace_enabled());
    let enc = m
        .asm_verified(
            "sub rsp, 40; mov ecx, -11; call GetStdHandle; add rsp, 40",
            m.code_address(),
        )
        .unwrap();
    m.execute_instruction(enc.bytes).unwrap();
    assert!(m.drain_traces().is_empty());

    m.reset().unwrap();
    assert!(!m.trace_enabled());
    m.set_trace_enabled(true).unwrap();
    assert!(m.trace_enabled());
}

#[test]
fn test_run_nasm_file_unicorn_x64_forward_call_and_local_labels() {
    let mut m = Machine::new_from_arch("x64").expect("init x64 unicorn");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let src = r#"
bits 64
default rel
global main

section .data
    align 16
seed:
    dq 10h

section .text
main:
    mov ecx, 0b0101     ; 5
    call sum_to_n       ; forward call to helper below main
    mov rbx, 'A'        ; 0x41
    add rax, rbx
    lea rdx, [rel seed]
    add rax, qword [rdx]
    mov rcx, 2
.loop:                  ; local label with same name as sum_to_n.loop
    inc rax
    dec rcx
    jnz .loop
    ret

sum_to_n:
    xor eax, eax
.loop:
    add eax, ecx
    dec ecx
    jnz .loop
    ret
"#;
    let rsp_before = m.reg_read_by_name("rsp").unwrap();
    let res = m.run_nasm_file(src, None).expect("run nasm file");
    assert_eq!(res.entry_label.as_deref(), Some("main"));
    assert!(res.exec_error.is_none(), "exec error: {:?}", res.exec_error);
    // 15 (sum 1..5) + 0x41 (65, 'A') + 0x10 (16, seed) + 2 (main.loop) = 98
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 98);
    assert_eq!(m.reg_read_by_name("rsp").unwrap(), rsp_before);
}

#[test]
fn test_run_nasm_file_unicorn_x32() {
    let mut m = Machine::new_from_arch("x32").expect("init x32 unicorn");
    m.configure_unicorn(0x01300000, 0x10000000, 0, 0x20000000, Prot::ALL)
        .expect("configure unicorn");

    let src = r#"
bits 32
global main

section .text
main:
    mov eax, 10h
    call double_eax
    ret

double_eax:
    shl eax, 1
    ret
"#;
    let res = m.run_nasm_file(src, None).expect("run x32 nasm file");
    assert_eq!(res.entry_label.as_deref(), Some("main"));
    assert!(res.exec_error.is_none(), "exec error: {:?}", res.exec_error);
    assert_eq!(m.reg_read_by_name("eax").unwrap(), 0x20);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn test_run_nasm_file_native_win64_example() {
    let mut m = Machine::new_from_arch_with_backend("x64", Backend::Native)
        .expect("spawn native win64 child");
    let src = std::fs::read_to_string("examples/nasm_program_win64.asm")
        .expect("read nasm_program_win64.asm");
    let res = m.run_nasm_file(&src, None).expect("run nasm win64 file");
    assert_eq!(res.entry_label.as_deref(), Some("main"));
    assert!(res.exec_error.is_none(), "exec error: {:?}", res.exec_error);
    let traces = m.drain_traces();
    assert!(
        traces
            .iter()
            .any(|t| t.starts_with("GetStdHandle(nStdHandle=STD_OUTPUT_HANDLE)")),
        "missing GetStdHandle trace: {:?}",
        traces
    );
    assert!(
        traces.iter().any(|t| t.contains("WriteFile(")
            && t.contains("\"Hello from NASM file mode!\\n\"")
            && t.ends_with(") = 1")),
        "missing WriteFile trace: {:?}",
        traces
    );
    let out = String::from_utf8_lossy(&m.drain_child_output()).to_string();
    assert!(
        out.contains("Hello from NASM file mode!"),
        "unexpected stdout: {:?}",
        out
    );
    assert_eq!(m.reg_read_by_name("rax").unwrap(), 15);
}
