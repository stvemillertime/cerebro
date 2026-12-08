! A branch to subroutine over "kernel32.dll" and its terminator, padded to an instruction.
! Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bsr     1f
    nop
    .asciz  "kernel32.dll"
    .p2align 1
1:  sts     pr, r4
    rts
    nop
