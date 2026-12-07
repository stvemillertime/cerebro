# A call over "kernel32.dll": the return address is the string.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    .ascii  "kernel32.dll"
1:  popl    %esi
    ret
