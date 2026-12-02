"""Exercise the shipped trampoline with real TCG interrupt/IRET transitions.

Vector 6 is delivered by INT and its saved RIP redirected to the test bytes.
This is explicit exception injection, not native PREFETCHW fault generation.
"""
import hashlib
import json
from pathlib import Path

import argparse
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

SOURCE = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--output-dir', type=Path,
                    default=SOURCE/'build_workspace/prefetch-tcg')
args = parser.parse_args()
ROOT = args.output_dir.resolve()
ROOT.mkdir(parents=True, exist_ok=True)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
cases = []
prefixes = [b'', bytes.fromhex('41'), bytes.fromhex('48'),
            bytes.fromhex('67'), bytes.fromhex('66'), bytes.fromhex('65'),
            bytes.fromhex('6741')]
for prefix in prefixes:
    for mod in range(3):
        for rm in range(8):
            for sib in (range(256) if rm == 4 else [None]):
                raw = prefix + bytes([0x0f, 0x0d, (mod << 6) | 8 | rm])
                if sib is not None:
                    raw += bytes([sib])
                size = (4 if mod == 2 or (mod == 0 and
                        (rm == 5 or (rm == 4 and (sib & 7) == 5)))
                        else (1 if mod == 1 else 0))
                raw += bytes(size)
                insn = next(decoder.disasm(raw, 0x1000, count=1), None)
                if insn is None or insn.mnemonic != 'prefetchw' or insn.size != len(raw):
                    raise ValueError('Reference decode failed: ' + raw.hex())
                cases.append({'id':len(cases), 'bytes':raw.hex(),
                              'expected_length':insn.size, 'kind':'valid'})
for encoding in ['0f0dc8','0f0d00','0f0d10','f00f0d09','0f0b','90']:
    cases.append({'id':len(cases), 'bytes':encoding,
                  'expected_length':0, 'kind':'defer'})
for case in cases:
    case['offset'] = 0x100
cases += [
    {'id':len(cases), 'bytes':'0f0d09', 'expected_length':3, 'offset':0xFFB, 'kind':'valid'},
    {'id':len(cases)+1, 'bytes':'0f0d0c2500000000', 'expected_length':0, 'offset':0xFFA, 'kind':'page_guard'},
    {'id':len(cases)+2, 'bytes':'0f', 'expected_length':0, 'offset':0xFFF, 'kind':'page_guard'},
    {'id':len(cases)+3, 'bytes':'41', 'expected_length':0, 'offset':0xFFF, 'kind':'page_guard'},
]
blob = (SOURCE/'blobs/tramp.bin').read_bytes()
(ROOT/'tramp-tested.bin').write_bytes(blob)
boot = (FIXTURE/'boot.s').read_text()
boot = boot.replace('or eax, 3', 'or eax, 7').replace('or eax, 0x83', 'or eax, 0x87')
boot = boot.replace('mov word ptr [rdi+4], 0x8e00', 'mov word ptr [rdi+4], 0xee00')
boot = boot.replace('.quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff',
                    '.quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff, 0x00affa000000ffff, 0x00cff2000000ffff, 0, 0')
boot = boot.replace('.word 23', '.word 55')
boot = boot.replace('    mov byte ptr [rip + ud_seen], 1\n    add qword ptr [rsp], 5\n    iretq',
'''    push rax
    inc byte ptr [rip+ud_seen]
    mov rax,[rip+ud_resume]
    mov [rsp+8],rax
    pop rax
    iretq''')
rodata = []
def msg(label, value):
    rodata.append(f'{label}: .asciz {json.dumps(value+chr(10))}')
    return f' lea rsi,[rip+{label}]\n call puts\n'

text = boot + '\n.section .text\n.code64\nprobe_main:\n'
text += msg('banner','PREFETCHW_FULL_TRAP_TCG_V1')
text += ' mov eax,0x80000001\n cpuid\n bt ecx,8\n jc feature_on\n'
text += msg('cpuid_off','CPUID_PREFETCHW=0')+' jmp native_start\nfeature_on:\n'
text += msg('cpuid_on','CPUID_PREFETCHW=1')+'native_start:\n'
for name, encoding in [('ud2','0f0b'),('prefetchw','0f0d09'),('prefetchw_rex','410f0d09')]:
    text += f' mov byte ptr [rip+ud_seen],0\n lea rax,[rip+native_{name}_done]\n mov [rip+ud_resume],rax\n lea rcx,[rip+target]\n lea r9,[rip+target]\n'
    text += ' .byte '+','.join(hex(b) for b in bytes.fromhex(encoding))+'\n'
    text += f'native_{name}_done:\n cmp byte ptr [rip+ud_seen],0\n jne native_{name}_ud\n'
    text += msg(name+'_no_ud', f'NATIVE {name} UD=0')+f' jmp native_{name}_end\nnative_{name}_ud:\n'
    text += msg(name+'_yes_ud', f'NATIVE {name} UD=1')+f'native_{name}_end:\n'

text += '''
    # Install a 4 KiB test code mapping; the following virtual page is absent.
    lea rax,[rip+code_page]
    or eax,7
    mov [rip+code_pt],rax
    lea rax,[rip+code_pt]
    or eax,7
    mov [rip+pd+2*8],rax
    mov rax,cr3
    mov cr3,rax
    lea rax,[rip+kernel_irq_stack_top]
    mov [rip+tss+4],rax
    lea rax,[rip+tss]
    mov word ptr [rip+gdt+40],103
    mov word ptr [rip+gdt+42],ax
    shr rax,16
    mov byte ptr [rip+gdt+44],al
    mov byte ptr [rip+gdt+45],0x89
    mov byte ptr [rip+gdt+46],0
    mov byte ptr [rip+gdt+47],ah
    shr rax,16
    mov dword ptr [rip+gdt+48],eax
    mov ax,0x28
    ltr ax
    mov ecx,0xc0000102
    xor eax,eax
    xor edx,edx
    wrmsr
    lea rax,[rip+inject_ud]
    lea rdi,[rip+idt+6*16]
    call install_gate
    lea rax,[rip+capture]
    lea rdi,[rip+idt+128*16]
    call install_gate
    mov dword ptr [rip+mode],0
mode_start:
    mov dword ptr [rip+case_index],0
case_start:
    cld
    lea rdi,[rip+code_page]
    mov rax,0x9090909090909090
    mov ecx,512
    rep stosq
    mov word ptr [rip+code_page],0x06cd
    mov word ptr [rip+code_page+0x20],0x80cd
    mov eax,[rip+case_index]
    shl eax,4
    lea rbx,[rip+case_table]
    add rbx,rax
    mov eax,[rbx+8]
    mov [rip+expected_length],eax
    mov edx,[rbx+12]
    lea rax,[rdx+0x400000]
    mov [rip+fault_rip],rax
    lea rdi,[rip+code_page]
    add rdi,rdx
    mov ecx,4096
    sub ecx,edx
    cmp ecx,16
    jbe copy_case
    mov ecx,16
copy_case:
    mov rsi,[rbx]
    rep movsb
    mov eax,[rip+expected_length]
    test eax,eax
    jz expected_fallback
    lea rdi,[rip+code_page]
    add rdi,rdx
    add rdi,rax
    mov word ptr [rdi],0x80cd
    add rax,[rip+fault_rip]
    add rax,2
    mov [rip+expected_return],rax
    jmp prepare_frame
expected_fallback:
    mov qword ptr [rip+expected_return],0x400022
prepare_frame:
    mov dword ptr [rip+forwarded],0
    mov rax,2
    test dword ptr [rip+case_index],1
    jz set_flags
    mov rax,0xc97
set_flags:
    mov [rip+expected_flags],rax
    mov [rip+kernel_resume_rsp],rsp
    cmp dword ptr [rip+mode],3
    je enter_user
    mov [rip+expected_rsp],rsp
    push rax
    popfq
'''
registers = ['rax','rbx','rcx','rdx','rsi','rdi','rbp']+[f'r{i}' for i in range(8,16)]
sentinels = {r:0x1100+i for i,r in enumerate(registers)}
set_regs = '\n'.join(f' mov {r},{v}' for r,v in sentinels.items())+'\n'
text += set_regs + ' int 6\n ud2\nenter_user:\n'
text += '''
    lea rdx,[rip+user_stack_top]
    mov [rip+expected_rsp],rdx
    push 0x23
    push rdx
    push rax
    push 0x1b
    push 0x400000
'''+set_regs+' swapgs\n iretq\nkernel_resume:\n cld\n'
for i,r in enumerate(registers):
    text += f' cmp qword ptr [rip+captured_regs+{i*8}],{sentinels[r]}\n jne case_failed\n'
text += '''
    mov rax,[rip+expected_return]
    cmp [rip+captured_rip],rax
    jne case_failed
    mov rax,[rip+expected_flags]
    cmp [rip+captured_flags],rax
    jne case_failed
    mov rax,[rip+expected_rsp]
    cmp [rip+captured_rsp],rax
    jne case_failed
    cmp dword ptr [rip+expected_length],0
    sete al
    movzx eax,al
    cmp [rip+forwarded],eax
    jne case_failed
    cmp dword ptr [rip+mode],3
    je check_user_gs
    lea rax,[rip+kpcr]
    cmp [rip+captured_gs],rax
    jne case_failed
    cmp qword ptr [rip+captured_cs],8
    jne case_failed
    jmp case_passed
check_user_gs:
    cmp qword ptr [rip+captured_gs],0
    jne case_failed
    cmp qword ptr [rip+captured_cs],0x1b
    jne case_failed
    jmp case_passed
case_failed:
    inc dword ptr [rip+failures]
case_passed:
    inc dword ptr [rip+executed]
    inc dword ptr [rip+case_index]
'''
text += f' cmp dword ptr [rip+case_index],{len(cases)}\n jb case_start\n'
text += '''
    cmp dword ptr [rip+mode],0
    jne suite_done
    mov dword ptr [rip+mode],3
    jmp mode_start
suite_done:
'''
text += msg('executed_msg','FULL_TRAP_CASES:')+' mov eax,[rip+executed]\n call puthex\n'
text += msg('failures_msg','FULL_TRAP_FAILURES:')+' mov eax,[rip+failures]\n call puthex\n'
text += msg('finished','PROBE_COMPLETE')+' ret\n'
text += '''
install_gate:
    mov word ptr [rdi],ax
    mov word ptr [rdi+2],8
    mov word ptr [rdi+4],0xee00
    shr rax,16
    mov word ptr [rdi+6],ax
    shr rax,16
    mov dword ptr [rdi+8],eax
    ret
inject_ud:
    push rax
    mov rax,[rip+fault_rip]
    mov [rsp+8],rax
    pop rax
    jmp trampoline
fallback:
    # Undo the Windows prologue replayed by the trampoline's fallback.
    pop rbp
    add rsp,8
    push rax
    mov rax,[rsp+8]
    cmp rax,[rip+fault_rip]
    je fallback_rip_ok
    inc dword ptr [rip+failures]
fallback_rip_ok:
    mov qword ptr [rsp+8],0x400020
    inc dword ptr [rip+forwarded]
    pop rax
    iretq
capture:
'''
text += '\n'.join(f' mov [rip+captured_regs+{i*8}],{r}' for i,r in enumerate(registers))+'\n'
text += '''
    mov rax,[rsp]
    mov [rip+captured_rip],rax
    mov rax,[rsp+8]
    mov [rip+captured_cs],rax
    mov rax,[rsp+16]
    mov [rip+captured_flags],rax
    mov rax,[rsp+24]
    mov [rip+captured_rsp],rax
    mov ecx,0xc0000101
    rdmsr
    shl rdx,32
    or rax,rdx
    mov [rip+captured_gs],rax
    cmp dword ptr [rip+mode],3
    jne capture_kernel
    swapgs
capture_kernel:
    mov rsp,[rip+kernel_resume_rsp]
    jmp kernel_resume
unexpected:
    cld
'''+msg('unexpected_msg','UNEXPECTED_CX16_OR_LAHF_PATH')+'''    mov dx,0xf4
    mov al,0x11
    out dx,al
    hlt
puthex:
    push rax
    push rbx
    push rcx
    push rdx
    mov ebx,eax
    mov ecx,8
    mov dx,0xe9
hex_loop:
    rol ebx,4
    mov eax,ebx
    and eax,15
    add al,48
    cmp al,57
    jbe hex_emit
    add al,7
hex_emit:
    out dx,al
    loop hex_loop
    mov al,10
    out dx,al
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret
trampoline:
'''
replacements = []
for tag,target in [('e833333333','unexpected'),('e844444444','unexpected'),('e955667788','fallback'),('e999999999','unexpected')]:
    position = blob.index(bytes.fromhex(tag))
    replacements.append((position,target))
start = 0
for position,target in sorted(replacements):
    text += f' .incbin "tramp-tested.bin",{start},{position+1-start}\n .long {target} - . - 4\n'
    start=position+5
text += f' .incbin "tramp-tested.bin",{start}\n'
text += '\n.section .rodata\n'+'\n'.join(rodata)+'\n.align 8\ncase_table:\n'
text += '\n'.join(f' .long case_{c["id"]},0,{c["expected_length"]},{c["offset"]}' for c in cases)+'\n'
for case in cases:
    raw = bytes.fromhex(case['bytes'])
    text += f'case_{case["id"]}: .byte '+','.join(hex(b) for b in raw+bytes(16-len(raw)))+'\n'
text += '''
.section .bss
.align 4096
code_pt: .skip 4096
code_page: .skip 4096
.align 16
tss: .skip 104
.align 16
kernel_irq_stack: .skip 32768
kernel_irq_stack_top:
user_stack: .skip 32768
user_stack_top:
.align 8
ud_resume: .skip 8
kernel_resume_rsp: .skip 8
fault_rip: .skip 8
expected_rsp: .skip 8
expected_flags: .skip 8
expected_return: .skip 8
captured_regs: .skip 120
captured_rip: .skip 8
captured_flags: .skip 8
captured_rsp: .skip 8
captured_gs: .skip 8
captured_cs: .skip 8
expected_length: .skip 4
mode: .skip 4
case_index: .skip 4
forwarded: .skip 4
failures: .skip 4
executed: .skip 4
'''
(ROOT/'full-trap-probe.s').write_text(text)
(ROOT/'link.ld').write_text((FIXTURE/'link.ld').read_text())
manifest={'scope':__doc__, 'trampoline_sha256':hashlib.sha256(blob).hexdigest(), 'trampoline_bytes':len(blob),'case_count_per_privilege':len(cases),'expected_executed':len(cases)*2,'privileges':[0,3],'checks':['15 general registers','saved flags including DF','saved RIP','stack restoration','CS privilege','GS pairing','original exception fallback','same-page fetch bounds with next page unmapped'],'cases':cases}
(ROOT/'full-trap-manifest.json').write_text(json.dumps(manifest,indent=2))
print('Generated',len(cases)*2,'full trampoline cases')
