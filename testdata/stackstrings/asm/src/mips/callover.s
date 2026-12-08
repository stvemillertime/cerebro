# A branch and link over "kernel32.dll", its delay slot before the string: $ra is the string.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    .set    noreorder
    bal     1f
    nop
    .ascii  "kernel32.dll"
1:  move    $a0, $ra
    jr      $ra
    nop
