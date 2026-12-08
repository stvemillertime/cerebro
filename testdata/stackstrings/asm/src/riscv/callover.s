# A jump and link over "kernel32.dll": ra is the string. Uncompressed, so the assembler
# writes the jal as it stands. The target is written as an offset (to clang, a bare number
# is one): to a label the assembler leaves the offset to the linker, and shellcode is not
# linked.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .option norvc
    .option norelax
    jal     ra, 16
    .ascii  "kernel32.dll"
    mv      a0, ra
    ret
