# "kernel32" through a register: there is no push of eight bytes.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    movabsq $0x32336c656e72656b, %rax   # "kernel32"
    pushq   %rax
    movq    %rsp, %rax
    ret
