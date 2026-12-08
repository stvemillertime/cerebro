# A jump and link over "kernel32.dll" and its terminator, padded to an instruction.
# The target is an offset, as in callover.s.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .option norvc
    .option norelax
    jal     ra, 20
    .asciz  "kernel32.dll"
    .byte   0, 0, 0                 # to an instruction: this assembler pads code only with nops
    mv      a0, ra
    ret
