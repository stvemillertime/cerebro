# "kernel32.dll" and a push of zero for its terminator.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    pushl   $0
    pushl   $0x6c6c642e             # ".dll"
    pushl   $0x32336c65             # "el32"
    pushl   $0x6e72656b             # "kern"
    movl    %esp, %eax
    ret
