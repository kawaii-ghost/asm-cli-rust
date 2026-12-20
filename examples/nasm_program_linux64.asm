; Whole-file NASM Linux x64 example (no % macros)
; Run: ./target/release/asm-cli-rust examples/nasm_program_linux64.asm
; Or inspect after run: ./target/release/asm-cli-rust -i examples/nasm_program_linux64.asm

bits 64
default rel
global main

section .rodata
    align 16
msg:
    db `Hello from NASM file mode (Linux)!\n\0`
msg_len equ $ - msg - 1

section .text
main:
    mov rax, 1              ; sys_write
    mov rdi, 1              ; STDOUT_FILENO
    lea rsi, [rel msg]      ; buf
    mov rdx, msg_len        ; count
    syscall

    mov rcx, 5              ; sum 1..5 in forward-called helper
    call sum_to_n
    ret                     ; return value in eax (15)

sum_to_n:
    xor eax, eax
.loop:
    add eax, ecx
    dec ecx
    jnz .loop
    ret
