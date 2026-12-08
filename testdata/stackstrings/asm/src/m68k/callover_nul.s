| A branch to subroutine over "kernel32.dll" and its terminator, padded to an instruction.
| Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bsr.w   1f
    .asciz  "kernel32.dll"
    .even
1:  movea.l (%sp)+, %a0
    rts
