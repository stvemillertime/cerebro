| "kernel32.dll" pushed four bytes at a time, last first, with move.l and pea.
| Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    move.l  #0x2e646c6c, -(%sp)     | ".dll"
    move.l  #0x656c3332, -(%sp)     | "el32"
    pea     0x6b65726e              | "kern"
    movea.l %sp, %a0
    rts
