chars.sink STEXT nosplit size=4 align=0x0 args=0x8 locals=0x0 funcid=0x0
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), NOSPLIT|NOFRAME|ABIInternal, $0-8
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$5, chars.sink.arginfo1(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$6, chars.sink.argliveinfo(SB)
	0x0000 00000 (src/chars.go:7)	PCDATA	$3, $1
	0x0000 00000 (src/chars.go:7)	MOVBLZX	(AX), AX
	0x0003 00003 (src/chars.go:7)	RET
	0x0000 0f b6 00 c3                                      ....
chars.Build STEXT size=71 align=0x0 args=0x0 locals=0x20 funcid=0x0
	0x0000 00000 (src/chars.go:10)	TEXT	chars.Build(SB), ABIInternal, $32-0
	0x0000 00000 (src/chars.go:10)	CMPQ	SP, 16(R14)
	0x0004 00004 (src/chars.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/chars.go:10)	JLS	62
	0x0006 00006 (src/chars.go:10)	PCDATA	$0, $-1
	0x0006 00006 (src/chars.go:10)	PUSHQ	BP
	0x0007 00007 (src/chars.go:10)	MOVQ	SP, BP
	0x000a 00010 (src/chars.go:10)	SUBQ	$24, SP
	0x000e 00014 (src/chars.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/chars.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/chars.go:11)	LEAQ	chars.b+8(SP), AX
	0x0013 00019 (src/chars.go:11)	MOVUPS	X15, (AX)
	0x0017 00023 (src/chars.go:12)	MOVB	$107, chars.b+8(SP)
	0x001c 00028 (src/chars.go:13)	MOVL	$1701737061, chars.b+9(SP)
	0x0024 00036 (src/chars.go:17)	MOVQ	$30518475012322156, CX
	0x002e 00046 (src/chars.go:17)	MOVQ	CX, chars.b+13(SP)
	0x0033 00051 (src/chars.go:25)	PCDATA	$1, $0
	0x0033 00051 (src/chars.go:25)	CALL	chars.sink(SB)
	0x0038 00056 (src/chars.go:25)	ADDQ	$24, SP
	0x003c 00060 (src/chars.go:25)	POPQ	BP
	0x003d 00061 (src/chars.go:25)	RET
	0x003e 00062 (src/chars.go:25)	NOP
	0x003e 00062 (src/chars.go:10)	PCDATA	$1, $-1
	0x003e 00062 (src/chars.go:10)	PCDATA	$0, $-2
	0x003e 00062 (src/chars.go:10)	NOP
	0x0040 00064 (src/chars.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x0045 00069 (src/chars.go:10)	PCDATA	$0, $-1
	0x0045 00069 (src/chars.go:10)	JMP	0
	0x0000 49 3b 66 10 76 38 55 48 89 e5 48 83 ec 18 48 8d  I;f.v8UH..H...H.
	0x0010 44 24 08 44 0f 11 38 c6 44 24 08 6b c7 44 24 09  D$.D..8.D$.k.D$.
	0x0020 65 72 6e 65 48 b9 6c 33 32 2e 64 6c 6c 00 48 89  erneH.l32.dll.H.
	0x0030 4c 24 0d e8 00 00 00 00 48 83 c4 18 5d c3 66 90  L$......H...].f.
	0x0040 e8 00 00 00 00 eb b9                             .......
	rel 52+4 t=R_CALL chars.sink+0
	rel 65+4 t=R_CALL runtime.morestack_noctxt+0
go:cuinfo.producer.chars SDWARFCUINFO dupok size=0 align=0x0
	0x0000 72 65 67 61 62 69                                regabi
go:cuinfo.packagename.chars SDWARFCUINFO dupok size=0 align=0x0
	0x0000 63 68 61 72 73                                   chars
runtime.memequal64·f SRODATA dupok size=8 align=0x0
	0x0000 00 00 00 00 00 00 00 00                          ........
	rel 0+8 t=R_ADDR runtime.memequal64+0
runtime.gcbits.0100000000000000 SRODATA dupok size=8 align=0x8
	0x0000 01 00 00 00 00 00 00 00                          ........
type:.namedata.*[16]uint8- SRODATA dupok size=12 align=0x1
	0x0000 00 0a 2a 5b 31 36 5d 75 69 6e 74 38              ..*[16]uint8
runtime.memequal128·f SRODATA dupok size=8 align=0x0
	0x0000 00 00 00 00 00 00 00 00                          ........
	rel 0+8 t=R_ADDR runtime.memequal128+0
runtime.gcbits. SRODATA dupok size=0 align=0x8
type:[16]uint8 SRODATA dupok size=72 align=0x8
	0x0000 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0010 aa eb d0 49 0a 01 01 11 00 00 00 00 00 00 00 00  ...I............
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0040 10 00 00 00 00 00 00 00                          ........
	rel 24+8 t=R_ADDR runtime.memequal128·f+0
	rel 32+8 t=R_ADDR runtime.gcbits.+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[16]uint8-+0
	rel 44+4 t=RelocType(-32763) type:*[16]uint8+0
	rel 48+8 t=R_ADDR type:uint8+0
	rel 56+8 t=R_ADDR type:[]uint8+0
type:*[16]uint8 SRODATA dupok size=56 align=0x8
	0x0000 08 00 00 00 00 00 00 00 08 00 00 00 00 00 00 00  ................
	0x0010 27 5d bc 2f 28 08 08 16 00 00 00 00 00 00 00 00  ']./(...........
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00                          ........
	rel 24+8 t=R_ADDR runtime.memequal64·f+0
	rel 32+8 t=R_ADDR runtime.gcbits.0100000000000000+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[16]uint8-+0
	rel 48+8 t=R_ADDR type:[16]uint8+0
gclocals·wvjpxkknJ4nY1JtrArJJaw== SRODATA dupok size=10 align=0x4
	0x0000 02 00 00 00 01 00 00 00 01 00                    ..........
gclocals·J26BEvPExEQhJvjp9E8Whg== SRODATA dupok size=8 align=0x4
	0x0000 02 00 00 00 00 00 00 00                          ........
chars.sink.arginfo1 SRODATA static dupok size=3 align=0x1
	0x0000 00 08 ff                                         ...
chars.sink.argliveinfo SRODATA static dupok size=2 align=0x1
	0x0000 00 00                                            ..
gclocals·g5+hNtRBP6YXNjfog7aZjQ== SRODATA dupok size=8 align=0x4
	0x0000 01 00 00 00 00 00 00 00                          ........
