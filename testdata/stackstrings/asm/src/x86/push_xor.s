# "kernel32" and its terminator pushed from a register zeroed for it.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    xorl    %eax, %eax
    pushl   %eax                    # the terminator
    pushl   $0x32336c65             # "el32"
    pushl   $0x6e72656b             # "kern"
    movl    %esp, %eax
    ret
