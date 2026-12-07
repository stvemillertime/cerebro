# "kernel32.dll": the tail and its terminator are one sign-extended push.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    pushq   $0x6c6c642e                 # ".dll" and four zero bytes
    movabsq $0x32336c656e72656b, %rax   # "kernel32"
    pushq   %rax
    movq    %rsp, %rax
    ret
