# "cmd.exe": the terminator is the fourth byte of the last chunk.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    pushl   $0x00657865             # "exe\0"
    pushl   $0x2e646d63             # "cmd."
    movl    %esp, %eax
    ret
