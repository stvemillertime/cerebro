! A branch to subroutine over "kernel32.dll", its delay slot before the string: pr is the string.
! Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bsr     1f
    nop
    .ascii  "kernel32.dll"
1:  sts     pr, r4
    rts
    nop
