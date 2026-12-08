# A call over "kernel32.dll" and its terminator, whose return address is the argument of
# the next call: nothing pops it.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    .asciz  "kernel32.dll"
1:  call    *%ebx                   # LoadLibraryA("kernel32.dll")
    ret
