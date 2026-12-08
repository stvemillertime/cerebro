! A call over "kernel32.dll", its delay slot before the string: %o7 is the call itself,
! and the string is eight bytes on.
! Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    nop
    .ascii  "kernel32.dll"
1:  add     %o7, 8, %o0
    retl
    nop
