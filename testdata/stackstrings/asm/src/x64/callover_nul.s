# A call over "kernel32.dll" and its terminator.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    .asciz  "kernel32.dll"
1:  popq    %rsi
    ret
