long.sink STEXT nosplit size=4 align=0x0 args=0x8 locals=0x0 funcid=0x0
	0x0000 00000 (src/long.go:7)	TEXT	long.sink(SB), NOSPLIT|NOFRAME|ABIInternal, $0-8
	0x0000 00000 (src/long.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$5, long.sink.arginfo1(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$6, long.sink.argliveinfo(SB)
	0x0000 00000 (src/long.go:7)	PCDATA	$3, $1
	0x0000 00000 (src/long.go:7)	MOVBLZX	(AX), AX
	0x0003 00003 (src/long.go:7)	RET
	0x0000 0f b6 00 c3                                      ....
long.Build STEXT size=114 align=0x0 args=0x0 locals=0x30 funcid=0x0
	0x0000 00000 (src/long.go:10)	TEXT	long.Build(SB), ABIInternal, $48-0
	0x0000 00000 (src/long.go:10)	CMPQ	SP, 16(R14)
	0x0004 00004 (src/long.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/long.go:10)	JLS	107
	0x0006 00006 (src/long.go:10)	PCDATA	$0, $-1
	0x0006 00006 (src/long.go:10)	PUSHQ	BP
	0x0007 00007 (src/long.go:10)	MOVQ	SP, BP
	0x000a 00010 (src/long.go:10)	SUBQ	$40, SP
	0x000e 00014 (src/long.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/long.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/long.go:11)	LEAQ	long.b+8(SP), AX
	0x0013 00019 (src/long.go:11)	MOVUPS	X15, (AX)
	0x0017 00023 (src/long.go:11)	MOVUPS	X15, 16(AX)
	0x001c 00028 (src/long.go:12)	MOVB	$47, long.b+8(SP)
	0x0021 00033 (src/long.go:13)	MOVW	$29557, long.b+9(SP)
	0x0028 00040 (src/long.go:15)	MOVL	$1869361010, long.b+11(SP)
	0x0030 00048 (src/long.go:19)	MOVQ	$8241983636990878051, CX
	0x003a 00058 (src/long.go:19)	MOVQ	CX, long.b+15(SP)
	0x003f 00063 (src/long.go:27)	MOVQ	$7813865618886963045, CX
	0x0049 00073 (src/long.go:27)	MOVQ	CX, long.b+23(SP)
	0x004e 00078 (src/long.go:35)	MOVQ	$7451599682962403173, CX
	0x0058 00088 (src/long.go:35)	MOVQ	CX, long.b+31(SP)
	0x005d 00093 (src/long.go:43)	PCDATA	$1, $0
	0x005d 00093 (src/long.go:43)	NOP
	0x0060 00096 (src/long.go:43)	CALL	long.sink(SB)
	0x0065 00101 (src/long.go:43)	ADDQ	$40, SP
	0x0069 00105 (src/long.go:43)	POPQ	BP
	0x006a 00106 (src/long.go:43)	RET
	0x006b 00107 (src/long.go:43)	NOP
	0x006b 00107 (src/long.go:10)	PCDATA	$1, $-1
	0x006b 00107 (src/long.go:10)	PCDATA	$0, $-2
	0x006b 00107 (src/long.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x0070 00112 (src/long.go:10)	PCDATA	$0, $-1
	0x0070 00112 (src/long.go:10)	JMP	0
	0x0000 49 3b 66 10 76 65 55 48 89 e5 48 83 ec 28 48 8d  I;f.veUH..H..(H.
	0x0010 44 24 08 44 0f 11 38 44 0f 11 78 10 c6 44 24 08  D$.D..8D..x..D$.
	0x0020 2f 66 c7 44 24 09 75 73 c7 44 24 0b 72 2f 6c 6f  /f.D$.us.D$.r/lo
	0x0030 48 b9 63 61 6c 2f 73 68 61 72 48 89 4c 24 0f 48  H.cal/sharH.L$.H
	0x0040 b9 65 2f 65 78 61 6d 70 6c 48 89 4c 24 17 48 b9  .e/examplH.L$.H.
	0x0050 65 2f 63 6f 6e 66 69 67 48 89 4c 24 1f 0f 1f 00  e/configH.L$....
	0x0060 e8 00 00 00 00 48 83 c4 28 5d c3 e8 00 00 00 00  .....H..(]......
	0x0070 eb 8e                                            ..
	rel 97+4 t=R_CALL long.sink+0
	rel 108+4 t=R_CALL runtime.morestack_noctxt+0
go:cuinfo.producer.long SDWARFCUINFO dupok size=0 align=0x0
	0x0000 72 65 67 61 62 69                                regabi
go:cuinfo.packagename.long SDWARFCUINFO dupok size=0 align=0x0
	0x0000 6c 6f 6e 67                                      long
runtime.memequal64·f SRODATA dupok size=8 align=0x0
	0x0000 00 00 00 00 00 00 00 00                          ........
	rel 0+8 t=R_ADDR runtime.memequal64+0
runtime.gcbits.0100000000000000 SRODATA dupok size=8 align=0x8
	0x0000 01 00 00 00 00 00 00 00                          ........
type:.namedata.*[32]uint8- SRODATA dupok size=12 align=0x1
	0x0000 00 0a 2a 5b 33 32 5d 75 69 6e 74 38              ..*[32]uint8
type:.eqfunc.M32 SRODATA dupok size=16 align=0x0
	0x0000 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00 00  ........ .......
	rel 0+8 t=R_ADDR runtime.memequal_varlen+0
runtime.gcbits. SRODATA dupok size=0 align=0x8
type:[32]uint8 SRODATA dupok size=72 align=0x8
	0x0000 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ...............
	0x0010 aa 54 6c 6d 0a 01 01 11 00 00 00 00 00 00 00 00  .Tlm............
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0040 20 00 00 00 00 00 00 00                           .......
	rel 24+8 t=R_ADDR type:.eqfunc.M32+0
	rel 32+8 t=R_ADDR runtime.gcbits.+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[32]uint8-+0
	rel 44+4 t=RelocType(-32763) type:*[32]uint8+0
	rel 48+8 t=R_ADDR type:uint8+0
	rel 56+8 t=R_ADDR type:[]uint8+0
type:*[32]uint8 SRODATA dupok size=56 align=0x8
	0x0000 08 00 00 00 00 00 00 00 08 00 00 00 00 00 00 00  ................
	0x0010 26 f2 4c 61 28 08 08 16 00 00 00 00 00 00 00 00  &.La(...........
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00                          ........
	rel 24+8 t=R_ADDR runtime.memequal64·f+0
	rel 32+8 t=R_ADDR runtime.gcbits.0100000000000000+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[32]uint8-+0
	rel 48+8 t=R_ADDR type:[32]uint8+0
gclocals·wvjpxkknJ4nY1JtrArJJaw== SRODATA dupok size=10 align=0x4
	0x0000 02 00 00 00 01 00 00 00 01 00                    ..........
gclocals·J26BEvPExEQhJvjp9E8Whg== SRODATA dupok size=8 align=0x4
	0x0000 02 00 00 00 00 00 00 00                          ........
long.sink.arginfo1 SRODATA static dupok size=3 align=0x1
	0x0000 00 08 ff                                         ...
long.sink.argliveinfo SRODATA static dupok size=2 align=0x1
	0x0000 00 00                                            ..
gclocals·g5+hNtRBP6YXNjfog7aZjQ== SRODATA dupok size=8 align=0x4
	0x0000 01 00 00 00 00 00 00 00                          ........
