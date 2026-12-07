@ A branch with link over "kernel32.dll" and its terminator, padded to an instruction.
@ The target is a distance, as in callover.s.
@ Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .arm
    bl      . + 20
    .asciz  "kernel32.dll"
    .p2align 2
    mov     r0, lr
    bx      lr
