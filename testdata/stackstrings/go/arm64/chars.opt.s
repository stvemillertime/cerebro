chars.sink STEXT size=16 align=0x0 args=0x8 locals=0x0 funcid=0x0 leaf
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), LEAF|NOFRAME|ABIInternal, $0-8
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$5, chars.sink.arginfo1(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$6, chars.sink.argliveinfo(SB)
	0x0000 00000 (src/chars.go:7)	PCDATA	$3, $1
	0x0000 00000 (src/chars.go:7)	MOVBU	(R0), R0
	0x0004 00004 (src/chars.go:7)	RET	(R30)
	0x0000 00 00 40 39 c0 03 5f d6 00 00 00 00 00 00 00 00  ..@9.._.........
chars.Build STEXT size=112 align=0x0 args=0x0 locals=0x28 funcid=0x0
	0x0000 00000 (src/chars.go:10)	TEXT	chars.Build(SB), ABIInternal, $48-0
	0x0000 00000 (src/chars.go:10)	MOVD	16(g), R16
	0x0004 00004 (src/chars.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/chars.go:10)	CMP	R16, RSP
	0x0008 00008 (src/chars.go:10)	BLS	88
	0x000c 00012 (src/chars.go:10)	PCDATA	$0, $-1
	0x000c 00012 (src/chars.go:10)	MOVD.W	R30, -48(RSP)
	0x0010 00016 (src/chars.go:10)	MOVD	R29, -8(RSP)
	0x0014 00020 (src/chars.go:10)	SUB	$8, RSP, R29
	0x0018 00024 (src/chars.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/chars.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/chars.go:11)	STP	(ZR, ZR), chars.b-16(SP)
	0x001c 00028 (src/chars.go:12)	MOVD	$107, R1
	0x0020 00032 (src/chars.go:12)	MOVB	R1, chars.b-16(SP)
	0x0024 00036 (src/chars.go:13)	MOVD	$1701737061, R1
	0x002c 00044 (src/chars.go:13)	MOVW	R1, chars.b-15(SP)
	0x0030 00048 (src/chars.go:17)	MOVD	$30518475012322156, R1
	0x0040 00064 (src/chars.go:17)	MOVD	R1, chars.b-11(SP)
	0x0044 00068 (src/chars.go:25)	MOVD	$chars.b-16(SP), R0
	0x0048 00072 (src/chars.go:25)	PCDATA	$1, $0
	0x0048 00072 (src/chars.go:25)	CALL	chars.sink(SB)
	0x004c 00076 (src/chars.go:25)	MOVD	-8(RSP), R29
	0x0050 00080 (src/chars.go:25)	MOVD.P	48(RSP), R30
	0x0054 00084 (src/chars.go:25)	RET	(R30)
	0x0058 00088 (src/chars.go:25)	NOP
	0x0058 00088 (src/chars.go:10)	PCDATA	$1, $-1
	0x0058 00088 (src/chars.go:10)	PCDATA	$0, $-2
	0x0058 00088 (src/chars.go:10)	MOVD	R30, R3
	0x005c 00092 (src/chars.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x0060 00096 (src/chars.go:10)	PCDATA	$0, $-1
	0x0060 00096 (src/chars.go:10)	JMP	0
	0x0000 90 0b 40 f9 ff 63 30 eb 89 02 00 54 fe 0f 1d f8  ..@..c0....T....
	0x0010 fd 83 1f f8 fd 23 00 d1 ff ff 01 a9 61 0d 80 d2  .....#......a...
	0x0020 e1 63 00 39 a1 4c 8e d2 c1 ad ac f2 e1 93 01 b8  .c.9.L..........
	0x0030 81 6d 86 d2 41 c6 a5 f2 81 8c cd f2 81 0d e0 f2  .m..A...........
	0x0040 e1 d3 01 f8 e0 63 00 91 00 00 00 94 fd 83 5f f8  .....c........_.
	0x0050 fe 07 43 f8 c0 03 5f d6 e3 03 1e aa 00 00 00 94  ..C..._.........
	0x0060 e8 ff ff 17 00 00 00 00 00 00 00 00 00 00 00 00  ................
	rel 72+4 t=R_CALLARM64 chars.sink+0
	rel 92+4 t=R_CALLARM64 runtime.morestack_noctxt+0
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
