.intel_syntax noprefix
.section .multiboot,"a"
.align 4
.long 0x1badb002, 3, -(0x1badb002 + 3)
.section .text
.code32
.global _start
_start:
    cli
    mov esp, offset stack_top
    mov eax, offset pdpt
    or eax, 3
    mov [pml4], eax
    mov [pml4 + 256*8], eax
    mov eax, offset pd
    or eax, 3
    mov [pdpt], eax
    xor ecx, ecx
1:  mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov [pd + ecx*8], eax
    inc ecx
    cmp ecx, 512
    jne 1b
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, offset pml4
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax
    lgdt [gdt_ptr]
    ljmp 8, offset long_mode
.code64
long_mode:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    lea rsp, [rip + stack_top]
    # Mask hardware interrupts: the probe deliberately keeps IF=0.
    mov al, 0xff
    out 0x21, al
    out 0xa1, al
    # GS:[0x18] is the shim's per-CPU owner identifier.
    lea rax, [rip + kpcr]
    mov [rax+0x18], rax
    mov rdx, rax
    shr rdx, 32
    mov ecx, 0xc0000101
    wrmsr
    lea rax, [rip + invalid_opcode]
    lea rdi, [rip + idt + 6*16]
    mov word ptr [rdi], ax
    mov word ptr [rdi+2], 8
    mov word ptr [rdi+4], 0x8e00
    shr rax, 16
    mov word ptr [rdi+6], ax
    shr rax, 16
    mov dword ptr [rdi+8], eax
    lidt [rip + idt_ptr]
    call probe_main
    mov dx, 0xf4
    mov al, 0x10
    out dx, al
2:  hlt
    jmp 2b
invalid_opcode:
    mov byte ptr [rip + ud_seen], 1
    add qword ptr [rsp], 5
    iretq

# QEMU debug console, port E9. NUL-terminated messages, all registers preserved.
puts:
    push rax
    push rdx
    push rsi
    mov dx, 0xe9
3:  lodsb
    test al, al
    jz 4f
    out dx, al
    jmp 3b
4:  pop rsi
    pop rdx
    pop rax
    ret
.section .rodata
.align 8
gdt:
    .quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff
gdt_ptr:
    .word 23
    .long gdt
idt_ptr:
    .word 4095
    .long idt, 0
.section .bss
.align 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
kpcr: .skip 4096
.align 16
lockword: .skip 16
target: .skip 16
ud_seen: .skip 1
cx16_seen: .skip 1
.align 16
stack: .skip 32768
stack_top:
