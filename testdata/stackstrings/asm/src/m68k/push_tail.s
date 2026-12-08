| "cmd.exe": the tail and its terminator are one push.
| Hand-written, as shellcode is: no compiler writes this form. Assembled by build.sh.
    .text
    move.l  #0x65786500, -(%sp)     | "exe" and a zero byte
    move.l  #0x636d642e, -(%sp)     | "cmd."
    movea.l %sp, %a0
    rts
