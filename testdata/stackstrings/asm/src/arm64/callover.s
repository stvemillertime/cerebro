// A branch with link over "kernel32.dll": x30 is the string.
// Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    bl      1f
    .ascii  "kernel32.dll"
1:  mov     x0, x30
    ret
