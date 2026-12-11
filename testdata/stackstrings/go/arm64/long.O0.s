long.sink STEXT nosplit size=48 align=0x0 args=0x8 locals=0x18 funcid=0x0 leaf
	0x0000 00000 (src/long.go:7)	TEXT	long.sink(SB), NOSPLIT|LEAF|ABIInternal, $32-8
	0x0000 00000 (src/long.go:7)	MOVD.W	R30, -32(RSP)
	0x0004 00004 (src/long.go:7)	MOVD	R29, -8(RSP)
	0x0008 00008 (src/long.go:7)	SUB	$8, RSP, R29
	0x000c 00012 (src/long.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x000c 00012 (src/long.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x000c 00012 (src/long.go:7)	FUNCDATA	$5, long.sink.arginfo1(SB)
	0x000c 00012 (src/long.go:7)	MOVD	R0, long.b(FP)
	0x0010 00016 (src/long.go:7)	MOVB	ZR, long.~r0-1(SP)
	0x0014 00020 (src/long.go:7)	PCDATA	$0, $-2
	0x0014 00020 (src/long.go:7)	MOVB	(R0), R27
	0x0018 00024 (src/long.go:7)	PCDATA	$0, $-1
	0x0018 00024 (src/long.go:7)	MOVBU	(R0), R0
	0x001c 00028 (src/long.go:7)	MOVB	R0, long.~r0-1(SP)
	0x0020 00032 (src/long.go:7)	ADD	$24, RSP, R29
	0x0024 00036 (src/long.go:7)	ADD	$32, RSP
	0x0028 00040 (src/long.go:7)	RET	(R30)
	0x0000 fe 0f 1e f8 fd 83 1f f8 fd 23 00 d1 e0 17 00 f9  .........#......
	0x0010 ff 5f 00 39 1b 00 80 39 00 00 40 39 e0 5f 00 39  ._.9...9..@9._.9
	0x0020 fd 63 00 91 ff 83 00 91 c0 03 5f d6 00 00 00 00  .c........_.....
long.Build STEXT size=272 align=0x0 args=0x0 locals=0x38 funcid=0x0
	0x0000 00000 (src/long.go:10)	TEXT	long.Build(SB), ABIInternal, $64-0
	0x0000 00000 (src/long.go:10)	MOVD	16(g), R16
	0x0004 00004 (src/long.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/long.go:10)	CMP	R16, RSP
	0x0008 00008 (src/long.go:10)	BLS	260
	0x000c 00012 (src/long.go:10)	PCDATA	$0, $-1
	0x000c 00012 (src/long.go:10)	MOVD.W	R30, -64(RSP)
	0x0010 00016 (src/long.go:10)	MOVD	R29, -8(RSP)
	0x0014 00020 (src/long.go:10)	SUB	$8, RSP, R29
	0x0018 00024 (src/long.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/long.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0018 00024 (src/long.go:10)	MOVB	ZR, long.~r0-34(SP)
	0x001c 00028 (src/long.go:11)	MOVD	$long.b-33(SP), R1
	0x0020 00032 (src/long.go:11)	STP	(ZR, ZR), (R1)
	0x0024 00036 (src/long.go:11)	STP	(ZR, ZR), 16(R1)
	0x0028 00040 (src/long.go:12)	MOVD	$47, R1
	0x002c 00044 (src/long.go:12)	MOVB	R1, long.b-33(SP)
	0x0030 00048 (src/long.go:13)	MOVD	$117, R2
	0x0034 00052 (src/long.go:13)	MOVB	R2, long.b-32(SP)
	0x0038 00056 (src/long.go:14)	MOVD	$115, R2
	0x003c 00060 (src/long.go:14)	MOVB	R2, long.b-31(SP)
	0x0040 00064 (src/long.go:15)	MOVD	$114, R3
	0x0044 00068 (src/long.go:15)	MOVB	R3, long.b-30(SP)
	0x0048 00072 (src/long.go:16)	MOVB	R1, long.b-29(SP)
	0x004c 00076 (src/long.go:17)	MOVD	$108, R4
	0x0050 00080 (src/long.go:17)	MOVB	R4, long.b-28(SP)
	0x0054 00084 (src/long.go:18)	MOVD	$111, R5
	0x0058 00088 (src/long.go:18)	MOVB	R5, long.b-27(SP)
	0x005c 00092 (src/long.go:19)	MOVD	$99, R6
	0x0060 00096 (src/long.go:19)	MOVB	R6, long.b-26(SP)
	0x0064 00100 (src/long.go:20)	MOVD	$97, R7
	0x0068 00104 (src/long.go:20)	MOVB	R7, long.b-25(SP)
	0x006c 00108 (src/long.go:21)	MOVB	R4, long.b-24(SP)
	0x0070 00112 (src/long.go:22)	MOVB	R1, long.b-23(SP)
	0x0074 00116 (src/long.go:23)	MOVB	R2, long.b-22(SP)
	0x0078 00120 (src/long.go:24)	MOVD	$104, R2
	0x007c 00124 (src/long.go:24)	MOVB	R2, long.b-21(SP)
	0x0080 00128 (src/long.go:25)	MOVB	R7, long.b-20(SP)
	0x0084 00132 (src/long.go:26)	MOVB	R3, long.b-19(SP)
	0x0088 00136 (src/long.go:27)	MOVD	$101, R2
	0x008c 00140 (src/long.go:27)	MOVB	R2, long.b-18(SP)
	0x0090 00144 (src/long.go:28)	MOVB	R1, long.b-17(SP)
	0x0094 00148 (src/long.go:29)	MOVB	R2, long.b-16(SP)
	0x0098 00152 (src/long.go:30)	MOVD	$120, R3
	0x009c 00156 (src/long.go:30)	MOVB	R3, long.b-15(SP)
	0x00a0 00160 (src/long.go:31)	MOVB	R7, long.b-14(SP)
	0x00a4 00164 (src/long.go:32)	MOVD	$109, R3
	0x00a8 00168 (src/long.go:32)	MOVB	R3, long.b-13(SP)
	0x00ac 00172 (src/long.go:33)	MOVD	$112, R3
	0x00b0 00176 (src/long.go:33)	MOVB	R3, long.b-12(SP)
	0x00b4 00180 (src/long.go:34)	MOVB	R4, long.b-11(SP)
	0x00b8 00184 (src/long.go:35)	MOVB	R2, long.b-10(SP)
	0x00bc 00188 (src/long.go:36)	MOVB	R1, long.b-9(SP)
	0x00c0 00192 (src/long.go:37)	MOVB	R6, long.b-8(SP)
	0x00c4 00196 (src/long.go:38)	MOVB	R5, long.b-7(SP)
	0x00c8 00200 (src/long.go:39)	MOVD	$110, R1
	0x00cc 00204 (src/long.go:39)	MOVB	R1, long.b-6(SP)
	0x00d0 00208 (src/long.go:40)	MOVD	$102, R1
	0x00d4 00212 (src/long.go:40)	MOVB	R1, long.b-5(SP)
	0x00d8 00216 (src/long.go:41)	MOVD	$105, R1
	0x00dc 00220 (src/long.go:41)	MOVB	R1, long.b-4(SP)
	0x00e0 00224 (src/long.go:42)	MOVD	$103, R1
	0x00e4 00228 (src/long.go:42)	MOVB	R1, long.b-3(SP)
	0x00e8 00232 (src/long.go:43)	MOVD	$long.b-33(SP), R0
	0x00ec 00236 (src/long.go:43)	PCDATA	$1, $0
	0x00ec 00236 (src/long.go:43)	CALL	long.sink(SB)
	0x00f0 00240 (src/long.go:43)	MOVB	R0, long..autotmp_2-1(SP)
	0x00f4 00244 (src/long.go:43)	MOVB	R0, long.~r0-34(SP)
	0x00f8 00248 (src/long.go:43)	MOVD	-8(RSP), R29
	0x00fc 00252 (src/long.go:43)	MOVD.P	64(RSP), R30
	0x0100 00256 (src/long.go:43)	RET	(R30)
	0x0104 00260 (src/long.go:43)	NOP
	0x0104 00260 (src/long.go:10)	PCDATA	$1, $-1
	0x0104 00260 (src/long.go:10)	PCDATA	$0, $-2
	0x0104 00260 (src/long.go:10)	MOVD	R30, R3
	0x0108 00264 (src/long.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x010c 00268 (src/long.go:10)	PCDATA	$0, $-1
	0x010c 00268 (src/long.go:10)	JMP	0
	0x0000 90 0b 40 f9 ff 63 30 eb e9 07 00 54 fe 0f 1c f8  ..@..c0....T....
	0x0010 fd 83 1f f8 fd 23 00 d1 ff 5b 00 39 e1 5f 00 91  .....#...[.9._..
	0x0020 3f 7c 00 a9 3f 7c 01 a9 e1 05 80 d2 e1 5f 00 39  ?|..?|......._.9
	0x0030 a2 0e 80 d2 e2 63 00 39 62 0e 80 d2 e2 67 00 39  .....c.9b....g.9
	0x0040 43 0e 80 d2 e3 6b 00 39 e1 6f 00 39 84 0d 80 d2  C....k.9.o.9....
	0x0050 e4 73 00 39 e5 0d 80 d2 e5 77 00 39 66 0c 80 d2  .s.9.....w.9f...
	0x0060 e6 7b 00 39 27 0c 80 d2 e7 7f 00 39 e4 83 00 39  .{.9'......9...9
	0x0070 e1 87 00 39 e2 8b 00 39 02 0d 80 d2 e2 8f 00 39  ...9...9.......9
	0x0080 e7 93 00 39 e3 97 00 39 a2 0c 80 d2 e2 9b 00 39  ...9...9.......9
	0x0090 e1 9f 00 39 e2 a3 00 39 e3 0f 7d b2 e3 a7 00 39  ...9...9..}....9
	0x00a0 e7 ab 00 39 a3 0d 80 d2 e3 af 00 39 e3 0b 7c b2  ...9.......9..|.
	0x00b0 e3 b3 00 39 e4 b7 00 39 e2 bb 00 39 e1 bf 00 39  ...9...9...9...9
	0x00c0 e6 c3 00 39 e5 c7 00 39 c1 0d 80 d2 e1 cb 00 39  ...9...9.......9
	0x00d0 c1 0c 80 d2 e1 cf 00 39 21 0d 80 d2 e1 d3 00 39  .......9!......9
	0x00e0 e1 0c 80 d2 e1 d7 00 39 e0 5f 00 91 00 00 00 94  .......9._......
	0x00f0 e0 df 00 39 e0 5b 00 39 fd 83 5f f8 fe 07 44 f8  ...9.[.9.._...D.
	0x0100 c0 03 5f d6 e3 03 1e aa 00 00 00 94 bd ff ff 17  .._.............
	rel 236+4 t=R_CALLARM64 long.sink+0
	rel 264+4 t=R_CALLARM64 runtime.morestack_noctxt+0
go:cuinfo.producer.long SDWARFCUINFO dupok size=0 align=0x0
	0x0000 2d 4e 20 2d 6c 20 72 65 67 61 62 69              -N -l regabi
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
gclocals·g5+hNtRBP6YXNjfog7aZjQ== SRODATA dupok size=8 align=0x4
	0x0000 01 00 00 00 00 00 00 00                          ........
