@ A branch with link over "kernel32.dll": lr is the string.
@ The target is written as a distance: to a label the assembler leaves the offset to the linker,
@ and shellcode is not linked.
@ Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .arm
    bl      . + 16
    .ascii  "kernel32.dll"
    mov     r0, lr
    bx      lr
