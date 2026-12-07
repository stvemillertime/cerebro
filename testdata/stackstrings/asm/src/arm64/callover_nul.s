// A branch with link over "kernel32.dll" and its terminator, padded to an instruction.
// Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bl      1f
    .asciz  "kernel32.dll"
    .p2align 2
1:  mov     x0, x30
    ret
