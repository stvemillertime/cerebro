long.sink STEXT size=16 align=0x0 args=0x8 locals=0x0 funcid=0x0 leaf
	0x0000 00000 (src/long.go:7)	TEXT	long.sink(SB), LEAF|NOFRAME|ABIInternal, $0-8
	0x0000 00000 (src/long.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$5, long.sink.arginfo1(SB)
	0x0000 00000 (src/long.go:7)	FUNCDATA	$6, long.sink.argliveinfo(SB)
	0x0000 00000 (src/long.go:7)	PCDATA	$3, $1
	0x0000 00000 (src/long.go:7)	MOVBU	(R0), R0
	0x0004 00004 (src/long.go:7)	RET	(R30)
	0x0000 00 00 40 39 c0 03 5f d6 00 00 00 00 00 00 00 00  ..@9.._.........
long.Build STEXT size=160 align=0x0 args=0x0 locals=0x38 funcid=0x0
	0x0000 00000 (src/long.go:10)	TEXT	long.Build(SB), ABIInternal, $64-0
	0x0000 00000 (src/long.go:10)	MOVD	16(g), R16
	0x0004 00004 (src/long.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/long.go:10)	CMP	R16, RSP
	0x0008 00008 (src/long.go:10)	BLS	140
	0x000c 00012 (src/long.go:10)	PCDATA	$0, $-1
	0x000c 00012 (src/long.go:10)	MOVD.W	R30, -64(RSP)
	0x0010 00016 (src/long.go:10)	MOVD	R29, -8(RSP)
	0x0014 00020 (src/long.go:10)	SUB	$8, RSP, R29
	0x0018 00024 (src/long.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/long.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/long.go:11)	MOVD	$long.b-32(SP), R0
	0x001c 00028 (src/long.go:11)	STP	(ZR, ZR), (R0)
	0x0020 00032 (src/long.go:11)	STP	(ZR, ZR), 16(R0)
	0x0024 00036 (src/long.go:12)	MOVD	$47, R1
	0x0028 00040 (src/long.go:12)	MOVB	R1, long.b-32(SP)
	0x002c 00044 (src/long.go:13)	MOVD	$29557, R1
	0x0030 00048 (src/long.go:13)	MOVH	R1, long.b-31(SP)
	0x0034 00052 (src/long.go:15)	MOVD	$1869361010, R1
	0x003c 00060 (src/long.go:15)	MOVW	R1, long.b-29(SP)
	0x0040 00064 (src/long.go:19)	MOVD	$8241983636990878051, R1
	0x0050 00080 (src/long.go:19)	MOVD	$7813865618886963045, R2
	0x0060 00096 (src/long.go:19)	PCDATA	$0, $-3
	0x0060 00096 (src/long.go:19)	STP	(R1, R2), long.b-25(SP)
	0x0068 00104 (src/long.go:19)	PCDATA	$0, $-1
	0x0068 00104 (src/long.go:35)	MOVD	$7451599682962403173, R1
	0x0078 00120 (src/long.go:35)	MOVD	R1, long.b-9(SP)
	0x007c 00124 (src/long.go:43)	PCDATA	$1, $0
	0x007c 00124 (src/long.go:43)	CALL	long.sink(SB)
	0x0080 00128 (src/long.go:43)	MOVD	-8(RSP), R29
	0x0084 00132 (src/long.go:43)	MOVD.P	64(RSP), R30
	0x0088 00136 (src/long.go:43)	RET	(R30)
	0x008c 00140 (src/long.go:43)	NOP
	0x008c 00140 (src/long.go:10)	PCDATA	$1, $-1
	0x008c 00140 (src/long.go:10)	PCDATA	$0, $-2
	0x008c 00140 (src/long.go:10)	MOVD	R30, R3
	0x0090 00144 (src/long.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x0094 00148 (src/long.go:10)	PCDATA	$0, $-1
	0x0094 00148 (src/long.go:10)	JMP	0
	0x0000 90 0b 40 f9 ff 63 30 eb 29 04 00 54 fe 0f 1c f8  ..@..c0.)..T....
	0x0010 fd 83 1f f8 fd 23 00 d1 e0 63 00 91 1f 7c 00 a9  .....#...c...|..
	0x0020 1f 7c 01 a9 e1 05 80 d2 e1 63 00 39 a1 6e 8e d2  .|.......c.9.n..
	0x0030 e1 93 01 78 41 ee 85 d2 81 ed ad f2 e1 b3 01 b8  ...xA...........
	0x0040 61 2c 8c d2 81 ed a5 f2 61 0e cd f2 21 4c ee f2  a,......a...!L..
	0x0050 a2 ec 85 d2 a2 0c af f2 22 ac cd f2 02 8e ed f2  ........".......
	0x0060 fb 7f 00 91 61 0b 00 a9 a1 ec 85 d2 61 ec ad f2  ....a.......a...
	0x0070 c1 cd cc f2 21 ed ec f2 e1 f3 02 f8 00 00 00 94  ....!...........
	0x0080 fd 83 5f f8 fe 07 44 f8 c0 03 5f d6 e3 03 1e aa  .._...D..._.....
	0x0090 00 00 00 94 db ff ff 17 00 00 00 00 00 00 00 00  ................
	rel 124+4 t=R_CALLARM64 long.sink+0
	rel 144+4 t=R_CALLARM64 runtime.morestack_noctxt+0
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
