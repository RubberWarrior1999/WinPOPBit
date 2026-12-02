.intel_syntax noprefix
.text
.globl tramp
tramp:
    push r8
    push r9
    push r10
    push r11
    mov  r9, qword ptr [rsp+0x28]
    test r9b, 3
    jz   1f
    swapgs
1:  mov  r8, qword ptr [rsp+0x20]
    # Do not read a dword or the CX16 ModR/M across the faulting code page.
    mov  r9, r8
    and  r9d, 0xFFF
    cmp  r9d, 0xFFB
    ja   8f
    cmp  dword ptr [r8], 0xC70F49F0
    jne  8f
    movzx r9d, byte ptr [r8+4]
    cmp  r9b, 0x0A
    je   2f
    cmp  r9b, 0x0B
    jne  9f
    sti
    mov  r8, qword ptr [r11]
    .byte 0xE8, 0x33, 0x33, 0x33, 0x33
    jmp  3f
2:  sti
    mov  r8, qword ptr [r10]
    .byte 0xE8, 0x44, 0x44, 0x44, 0x44
3:  jz   4f
    and  dword ptr [rsp+0x30], 0xFFFFFFBF
    jmp  5f
4:  or   dword ptr [rsp+0x30], 0x40
5:  add  qword ptr [rsp+0x20], 5
    jmp  6f
8:  # The faulting RIP is fetchable. Read only within that same page and
    # defer cross-page instructions to Windows' normal exception path.
    # R8 = original RIP; R11 = consumed bytes; R9/R10 = decoder scratch.
    xor  r11d, r11d
.Lpf_prefix:
    cmp  r11d, 12
    ja   87f
    mov  r9, r8
    and  r9d, 0xFFF
    add  r9d, r11d
    cmp  r9d, 0x1000
    jae  87f
    movzx r9d, byte ptr [r8+r11]
    cmp  r9d, 0x40
    jb   .Lpf_legacy
    cmp  r9d, 0x4F
    jbe  .Lpf_consume
.Lpf_legacy:
    cmp  r9d, 0x66
    je   .Lpf_consume
    cmp  r9d, 0x67
    je   .Lpf_consume
    cmp  r9d, 0x26
    je   .Lpf_consume
    cmp  r9d, 0x2E
    je   .Lpf_consume
    cmp  r9d, 0x36
    je   .Lpf_consume
    cmp  r9d, 0x3E
    je   .Lpf_consume
    cmp  r9d, 0x64
    je   .Lpf_consume
    cmp  r9d, 0x65
    je   .Lpf_consume
    jmp  .Lpf_opcode
.Lpf_consume:
    inc  r11d
    jmp  .Lpf_prefix
.Lpf_opcode:
    mov  r9, r8
    and  r9d, 0xFFF
    add  r9d, r11d
    cmp  r9d, 0xFFD
    ja   87f
    cmp  word ptr [r8+r11], 0x0D0F
    jne  87f
    movzx r9d, byte ptr [r8+r11+2]
    mov  r10d, r9d
    and  r10d, 0x38
    cmp  r10d, 8                 # Only 0F 0D /1, not other opcode groups.
    jne  87f
    mov  r10d, r9d
    shr  r10d, 6
    cmp  r10d, 3                 # A register operand is not PREFETCHW.
    je   87f
    and  r9d, 7
    add  r11d, 3
    cmp  r9d, 4
    jne  .Lpf_displacement
    # SIB is an additional byte, and base=5 with mod=0 needs disp32.
    mov  r9, r8
    and  r9d, 0xFFF
    add  r9d, r11d
    cmp  r9d, 0x1000
    jae  87f
    cmp  r11d, 15
    jae  87f
    movzx r9d, byte ptr [r8+r11]
    and  r9d, 7
    inc  r11d
.Lpf_displacement:
    test r10d, r10d
    jne  .Lpf_mod_nonzero
    cmp  r9d, 5
    jne  .Lpf_finish
    add  r11d, 4
    jmp  .Lpf_finish
.Lpf_mod_nonzero:
    cmp  r10d, 1
    jne  .Lpf_disp32
    inc  r11d
    jmp  .Lpf_finish
.Lpf_disp32:
    add  r11d, 4
.Lpf_finish:
    cmp  r11d, 15
    ja   87f
    mov  r9, r8
    and  r9d, 0xFFF
    add  r9d, r11d
    cmp  r9d, 0x1000
    ja   87f
    add  qword ptr [rsp+0x20], r11
    jmp  6f
87: cmp  byte ptr [r8], 0x9F
    je   88f
    cmp  byte ptr [r8], 0x9E
    jne  9f
88: .byte 0xE9, 0x99, 0x99, 0x99, 0x99
6:  mov  r9, qword ptr [rsp+0x28]
    test r9b, 3
    jz   85f
    swapgs
85: pop  r11
    pop  r10
    pop  r9
    pop  r8
    iretq
9:  mov  r10, qword ptr [rsp+0x28]
    test r10b, 3
    jz   7f
    swapgs
7:  pop  r11
    pop  r10
    pop  r9
    pop  r8
    sub  rsp, 8
    push rbp
    .byte 0xE9, 0x55, 0x66, 0x77, 0x88
