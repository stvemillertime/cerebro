# "kernel32" and its terminator pushed from a register zeroed for it, which is one of
# r8 to r15 (a push with a REX prefix of its own).
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    xorl    %r12d, %r12d
    pushq   %r12                        # the terminator
    movabsq $0x32336c656e72656b, %rax   # "kernel32"
    pushq   %rax
    movq    %rsp, %rcx
    ret
