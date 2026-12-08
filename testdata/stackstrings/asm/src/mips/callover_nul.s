# A branch and link over "kernel32.dll" and its terminator, padded to an instruction.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .set    noreorder
    bal     1f
    nop
    .asciz  "kernel32.dll"
    .p2align 2
1:  move    $a0, $ra
    jr      $ra
    nop
