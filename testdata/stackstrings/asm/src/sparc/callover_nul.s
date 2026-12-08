! A call over "kernel32.dll" and its terminator, padded to an instruction.
! Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    call    1f
    nop
    .asciz  "kernel32.dll"
    .byte   0, 0, 0                 ! to an instruction: this assembler pads code only with nops
1:  add     %o7, 8, %o0
    retl
    nop
