# A call over "kernel32.dll" and its terminator, whose return address is read from the
# stack as the argument of the next call, not popped.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    .asciz  "kernel32.dll"
1:  movq    (%rsp), %rcx                # the first argument
    call    *%rbx                       # LoadLibraryA("kernel32.dll")
    ret
