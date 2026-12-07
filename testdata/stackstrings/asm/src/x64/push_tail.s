# "cmd.exe" and its terminator in one register, here r10.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    movabsq $0x006578652e646d63, %r10   # "cmd.exe\0"
    pushq   %r10
    movq    %rsp, %rax
    ret
