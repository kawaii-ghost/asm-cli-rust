; Whole-file NASM Windows x64 example (no % macros)
; Run: .\target\release\asm-cli-rust.exe examples\nasm_program_win64.asm
; Or inspect after run: .\target\release\asm-cli-rust.exe -i examples\nasm_program_win64.asm

bits 64
default rel
global main
extern GetStdHandle, WriteFile

section .rdata
    align 16
msg:
    db `Hello from NASM file mode!\n\0`
msg_len equ $ - msg - 1

section .text
main:
    sub rsp, 40             ; shadow space + 16-byte alignment
    mov ecx, -11            ; STD_OUTPUT_HANDLE
    call GetStdHandle

    mov rcx, rax            ; hFile
    lea rdx, [rel msg]      ; lpBuffer
    mov r8d, msg_len        ; nNumberOfBytesToWrite
    xor r9d, r9d            ; lpNumberOfBytesWritten = NULL
    mov qword [rsp+32], 0   ; lpOverlapped = NULL
    call WriteFile

    mov ecx, 5              ; sum 1..5 in forward-called helper
    call sum_to_n
    add rsp, 40
    ret                     ; return value in eax (15)

sum_to_n:
    xor eax, eax
.loop:                      ; column-0 local label still scoped to sum_to_n
    add eax, ecx
    dec ecx
    jnz .loop
    ret
