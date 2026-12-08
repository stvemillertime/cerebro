| A branch to subroutine over "kernel32.dll": the return address on the stack is the string.
| Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bsr.w   1f
    .ascii  "kernel32.dll"
1:  movea.l (%sp)+, %a0
    rts
