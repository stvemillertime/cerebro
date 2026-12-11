chars.sink STEXT nosplit size=48 align=0x0 args=0x8 locals=0x18 funcid=0x0 leaf
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), NOSPLIT|LEAF|ABIInternal, $32-8
	0x0000 00000 (src/chars.go:7)	MOVD.W	R30, -32(RSP)
	0x0004 00004 (src/chars.go:7)	MOVD	R29, -8(RSP)
	0x0008 00008 (src/chars.go:7)	SUB	$8, RSP, R29
	0x000c 00012 (src/chars.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x000c 00012 (src/chars.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x000c 00012 (src/chars.go:7)	FUNCDATA	$5, chars.sink.arginfo1(SB)
	0x000c 00012 (src/chars.go:7)	MOVD	R0, chars.b(FP)
	0x0010 00016 (src/chars.go:7)	MOVB	ZR, chars.~r0-1(SP)
	0x0014 00020 (src/chars.go:7)	PCDATA	$0, $-2
	0x0014 00020 (src/chars.go:7)	MOVB	(R0), R27
	0x0018 00024 (src/chars.go:7)	PCDATA	$0, $-1
	0x0018 00024 (src/chars.go:7)	MOVBU	(R0), R0
	0x001c 00028 (src/chars.go:7)	MOVB	R0, chars.~r0-1(SP)
	0x0020 00032 (src/chars.go:7)	ADD	$24, RSP, R29
	0x0024 00036 (src/chars.go:7)	ADD	$32, RSP
	0x0028 00040 (src/chars.go:7)	RET	(R30)
	0x0000 fe 0f 1e f8 fd 83 1f f8 fd 23 00 d1 e0 17 00 f9  .........#......
	0x0010 ff 5f 00 39 1b 00 80 39 00 00 40 39 e0 5f 00 39  ._.9...9..@9._.9
	0x0020 fd 63 00 91 ff 83 00 91 c0 03 5f d6 00 00 00 00  .c........_.....
chars.Build STEXT size=176 align=0x0 args=0x0 locals=0x28 funcid=0x0
	0x0000 00000 (src/chars.go:10)	TEXT	chars.Build(SB), ABIInternal, $48-0
	0x0000 00000 (src/chars.go:10)	MOVD	16(g), R16
	0x0004 00004 (src/chars.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/chars.go:10)	CMP	R16, RSP
	0x0008 00008 (src/chars.go:10)	BLS	152
	0x000c 00012 (src/chars.go:10)	PCDATA	$0, $-1
	0x000c 00012 (src/chars.go:10)	MOVD.W	R30, -48(RSP)
	0x0010 00016 (src/chars.go:10)	MOVD	R29, -8(RSP)
	0x0014 00020 (src/chars.go:10)	SUB	$8, RSP, R29
	0x0018 00024 (src/chars.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/chars.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/chars.go:10)	MOVB	ZR, chars.~r0-18(SP)
	0x001c 00028 (src/chars.go:10)	PCDATA	$0, $-3
	0x001c 00028 (src/chars.go:11)	STP	(ZR, ZR), chars.b-17(SP)
	0x0024 00036 (src/chars.go:11)	PCDATA	$0, $-1
	0x0024 00036 (src/chars.go:12)	MOVD	$107, R1
	0x0028 00040 (src/chars.go:12)	MOVB	R1, chars.b-17(SP)
	0x002c 00044 (src/chars.go:13)	MOVD	$101, R1
	0x0030 00048 (src/chars.go:13)	MOVB	R1, chars.b-16(SP)
	0x0034 00052 (src/chars.go:14)	MOVD	$114, R2
	0x0038 00056 (src/chars.go:14)	MOVB	R2, chars.b-15(SP)
	0x003c 00060 (src/chars.go:15)	MOVD	$110, R2
	0x0040 00064 (src/chars.go:15)	MOVB	R2, chars.b-14(SP)
	0x0044 00068 (src/chars.go:16)	MOVB	R1, chars.b-13(SP)
	0x0048 00072 (src/chars.go:17)	MOVD	$108, R1
	0x004c 00076 (src/chars.go:17)	MOVB	R1, chars.b-12(SP)
	0x0050 00080 (src/chars.go:18)	MOVD	$51, R2
	0x0054 00084 (src/chars.go:18)	MOVB	R2, chars.b-11(SP)
	0x0058 00088 (src/chars.go:19)	MOVD	$50, R2
	0x005c 00092 (src/chars.go:19)	MOVB	R2, chars.b-10(SP)
	0x0060 00096 (src/chars.go:20)	MOVD	$46, R2
	0x0064 00100 (src/chars.go:20)	MOVB	R2, chars.b-9(SP)
	0x0068 00104 (src/chars.go:21)	MOVD	$100, R2
	0x006c 00108 (src/chars.go:21)	MOVB	R2, chars.b-8(SP)
	0x0070 00112 (src/chars.go:22)	MOVB	R1, chars.b-7(SP)
	0x0074 00116 (src/chars.go:23)	MOVB	R1, chars.b-6(SP)
	0x0078 00120 (src/chars.go:24)	MOVB	ZR, chars.b-5(SP)
	0x007c 00124 (src/chars.go:25)	MOVD	$chars.b-17(SP), R0
	0x0080 00128 (src/chars.go:25)	PCDATA	$1, $0
	0x0080 00128 (src/chars.go:25)	CALL	chars.sink(SB)
	0x0084 00132 (src/chars.go:25)	MOVB	R0, chars..autotmp_2-1(SP)
	0x0088 00136 (src/chars.go:25)	MOVB	R0, chars.~r0-18(SP)
	0x008c 00140 (src/chars.go:25)	MOVD	-8(RSP), R29
	0x0090 00144 (src/chars.go:25)	MOVD.P	48(RSP), R30
	0x0094 00148 (src/chars.go:25)	RET	(R30)
	0x0098 00152 (src/chars.go:25)	NOP
	0x0098 00152 (src/chars.go:10)	PCDATA	$1, $-1
	0x0098 00152 (src/chars.go:10)	PCDATA	$0, $-2
	0x0098 00152 (src/chars.go:10)	MOVD	R30, R3
	0x009c 00156 (src/chars.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x00a0 00160 (src/chars.go:10)	PCDATA	$0, $-1
	0x00a0 00160 (src/chars.go:10)	JMP	0
	0x0000 90 0b 40 f9 ff 63 30 eb 89 04 00 54 fe 0f 1d f8  ..@..c0....T....
	0x0010 fd 83 1f f8 fd 23 00 d1 ff 5b 00 39 fb 5f 00 91  .....#...[.9._..
	0x0020 7f 7f 00 a9 61 0d 80 d2 e1 5f 00 39 a1 0c 80 d2  ....a...._.9....
	0x0030 e1 63 00 39 42 0e 80 d2 e2 67 00 39 c2 0d 80 d2  .c.9B....g.9....
	0x0040 e2 6b 00 39 e1 6f 00 39 81 0d 80 d2 e1 73 00 39  .k.9.o.9.....s.9
	0x0050 62 06 80 d2 e2 77 00 39 42 06 80 d2 e2 7b 00 39  b....w.9B....{.9
	0x0060 c2 05 80 d2 e2 7f 00 39 82 0c 80 d2 e2 83 00 39  .......9.......9
	0x0070 e1 87 00 39 e1 8b 00 39 ff 8f 00 39 e0 5f 00 91  ...9...9...9._..
	0x0080 00 00 00 94 e0 9f 00 39 e0 5b 00 39 fd 83 5f f8  .......9.[.9.._.
	0x0090 fe 07 43 f8 c0 03 5f d6 e3 03 1e aa 00 00 00 94  ..C..._.........
	0x00a0 d8 ff ff 17 00 00 00 00 00 00 00 00 00 00 00 00  ................
	rel 128+4 t=R_CALLARM64 chars.sink+0
	rel 156+4 t=R_CALLARM64 runtime.morestack_noctxt+0
go:cuinfo.producer.chars SDWARFCUINFO dupok size=0 align=0x0
	0x0000 2d 4e 20 2d 6c 20 72 65 67 61 62 69              -N -l regabi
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
gclocals·g5+hNtRBP6YXNjfog7aZjQ== SRODATA dupok size=8 align=0x4
	0x0000 01 00 00 00 00 00 00 00                          ........
