| "kernel32.dll" and its terminator: the NULs do not fit the last push, so a clr comes first.
| Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    clr.l   -(%sp)                  | four zero bytes
    pea     0x2e646c6c              | ".dll"
    move.l  #0x656c3332, -(%sp)     | "el32"
    move.l  #0x6b65726e, -(%sp)     | "kern"
    movea.l %sp, %a0
    rts
