# A branch with link over "kernel32.dll": the link register is the string.
# Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bl      1f
    .ascii  "kernel32.dll"
1:  mflr    3
    blr
