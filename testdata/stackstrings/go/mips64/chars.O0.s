chars.sink STEXT size=32 align=0x0 args=0x10 locals=0x0 funcid=0x0 leaf
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), LEAF|NOFRAME|ABIInternal, $-8-16
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$0, gclocals·kX4bwiXK7mpLFRO/ju1zqQ==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$1, gclocals·YeUK6n5S8X3IB0iLvWMeNg==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$5, chars.sink.arginfo1(SB)
	0x0000 00000 (src/chars.go:7)	MOVB	R0, chars.~r0+8(FP)
	0x0004 00004 (src/chars.go:7)	MOVV	chars.b(FP), R1
	0x0008 00008 (src/chars.go:7)	PCDATA	$0, $-2
	0x0008 00008 (src/chars.go:7)	MOVB	(R1), R23
	0x000c 00012 (src/chars.go:7)	PCDATA	$0, $-1
	0x000c 00012 (src/chars.go:7)	MOVBU	(R1), R1
	0x0010 00016 (src/chars.go:7)	MOVB	R1, chars.~r0+8(FP)
	0x0014 00020 (src/chars.go:7)	JMP	(R31)
	0x0018 00024 (src/chars.go:7)	NOOP
	0x0000 a3 a0 00 10 df a1 00 08 80 37 00 00 90 21 00 00  .........7...!..
	0x0010 a3 a1 00 10 03 e0 00 08 00 00 00 00 00 00 00 00  ................
chars.Build STEXT size=216 align=0x0 args=0x8 locals=0x28 funcid=0x0
	0x0000 00000 (src/chars.go:10)	TEXT	chars.Build(SB), ABIInternal, $40-8
	0x0000 00000 (src/chars.go:10)	MOVV	16(g), R1
	0x0004 00004 (src/chars.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/chars.go:10)	SGTU	R29, R1, R1
	0x0008 00008 (src/chars.go:10)	BNE	R1, 36
	0x000c 00012 (src/chars.go:10)	NOOP
	0x0010 00016 (src/chars.go:10)	MOVV	R31, R3
	0x0014 00020 (src/chars.go:10)	PCDATA	$1, $-1
	0x0014 00020 (src/chars.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x0018 00024 (src/chars.go:10)	NOOP
	0x001c 00028 (src/chars.go:10)	PCDATA	$0, $-1
	0x001c 00028 (src/chars.go:10)	JMP	0
	0x0020 00032 (src/chars.go:10)	NOOP
	0x0024 00036 (src/chars.go:10)	NOP
	0x0024 00036 (src/chars.go:10)	PCDATA	$0, $-2
	0x0024 00036 (src/chars.go:10)	MOVV	R31, -48(R29)
	0x0028 00040 (src/chars.go:10)	ADDV	$-48, R29
	0x002c 00044 (src/chars.go:10)	PCDATA	$0, $-1
	0x002c 00044 (src/chars.go:10)	MOVV	R31, (R29)
	0x0030 00048 (src/chars.go:10)	FUNCDATA	$0, gclocals·NLxIdQ3ruFNQk7Per4isfw==(SB)
	0x0030 00048 (src/chars.go:10)	FUNCDATA	$1, gclocals·NLxIdQ3ruFNQk7Per4isfw==(SB)
	0x0030 00048 (src/chars.go:10)	MOVB	R0, chars.~r0(FP)
	0x0034 00052 (src/chars.go:11)	MOVV	$chars.b-17(SP), R1
	0x0038 00056 (src/chars.go:11)	MOVV	$chars.b-2(SP), R2
	0x003c 00060 (src/chars.go:11)	ADDVU	$-1, R1
	0x0040 00064 (src/chars.go:11)	MOVB	R0, 1(R1)
	0x0044 00068 (src/chars.go:11)	ADDVU	$1, R1
	0x0048 00072 (src/chars.go:11)	BNE	R2, R1, 64
	0x004c 00076 (src/chars.go:11)	NOOP
	0x0050 00080 (src/chars.go:12)	MOVV	$107, R2
	0x0054 00084 (src/chars.go:12)	MOVB	R2, chars.b-17(SP)
	0x0058 00088 (src/chars.go:13)	MOVV	$101, R2
	0x005c 00092 (src/chars.go:13)	MOVB	R2, chars.b-16(SP)
	0x0060 00096 (src/chars.go:14)	MOVV	$114, R3
	0x0064 00100 (src/chars.go:14)	MOVB	R3, chars.b-15(SP)
	0x0068 00104 (src/chars.go:15)	MOVV	$110, R3
	0x006c 00108 (src/chars.go:15)	MOVB	R3, chars.b-14(SP)
	0x0070 00112 (src/chars.go:16)	MOVB	R2, chars.b-13(SP)
	0x0074 00116 (src/chars.go:17)	MOVV	$108, R2
	0x0078 00120 (src/chars.go:17)	MOVB	R2, chars.b-12(SP)
	0x007c 00124 (src/chars.go:18)	MOVV	$51, R3
	0x0080 00128 (src/chars.go:18)	MOVB	R3, chars.b-11(SP)
	0x0084 00132 (src/chars.go:19)	MOVV	$50, R3
	0x0088 00136 (src/chars.go:19)	MOVB	R3, chars.b-10(SP)
	0x008c 00140 (src/chars.go:20)	MOVV	$46, R3
	0x0090 00144 (src/chars.go:20)	MOVB	R3, chars.b-9(SP)
	0x0094 00148 (src/chars.go:21)	MOVV	$100, R3
	0x0098 00152 (src/chars.go:21)	MOVB	R3, chars.b-8(SP)
	0x009c 00156 (src/chars.go:22)	MOVB	R2, chars.b-7(SP)
	0x00a0 00160 (src/chars.go:23)	MOVB	R2, chars.b-6(SP)
	0x00a4 00164 (src/chars.go:24)	MOVB	R0, chars.b-5(SP)
	0x00a8 00168 (src/chars.go:25)	MOVV	$chars.b-17(SP), R2
	0x00ac 00172 (src/chars.go:25)	MOVV	R2, 8(R29)
	0x00b0 00176 (src/chars.go:25)	PCDATA	$1, $0
	0x00b0 00176 (src/chars.go:25)	CALL	chars.sink(SB)
	0x00b4 00180 (src/chars.go:25)	NOOP
	0x00b8 00184 (src/chars.go:25)	MOVBU	16(R29), R2
	0x00bc 00188 (src/chars.go:25)	MOVB	R2, chars..autotmp_2-1(SP)
	0x00c0 00192 (src/chars.go:25)	MOVB	R2, chars.~r0(FP)
	0x00c4 00196 (src/chars.go:25)	MOVV	(R29), R31
	0x00c8 00200 (src/chars.go:25)	ADDV	$48, R29
	0x00cc 00204 (src/chars.go:25)	JMP	(R31)
	0x00d0 00208 (src/chars.go:25)	NOOP
	0x0000 df c1 00 10 00 3d 08 2b 14 20 00 06 00 00 00 00  .....=.+. ......
	0x0010 00 1f 18 25 0c 00 00 05 00 00 00 00 10 00 ff f8  ...%............
	0x0020 00 00 00 00 ff bf ff d0 63 bd ff d0 ff bf 00 00  ........c.......
	0x0030 a3 a0 00 38 67 a1 00 1f 67 a2 00 2e 64 21 ff ff  ...8g...g...d!..
	0x0040 a0 20 00 01 64 21 00 01 14 41 ff fd 00 00 00 00  . ..d!...A......
	0x0050 64 02 00 6b a3 a2 00 1f 64 02 00 65 a3 a2 00 20  d..k....d..e... 
	0x0060 64 03 00 72 a3 a3 00 21 64 03 00 6e a3 a3 00 22  d..r...!d..n..."
	0x0070 a3 a2 00 23 64 02 00 6c a3 a2 00 24 64 03 00 33  ...#d..l...$d..3
	0x0080 a3 a3 00 25 64 03 00 32 a3 a3 00 26 64 03 00 2e  ...%d..2...&d...
	0x0090 a3 a3 00 27 64 03 00 64 a3 a3 00 28 a3 a2 00 29  ...'d..d...(...)
	0x00a0 a3 a2 00 2a a3 a0 00 2b 67 a2 00 1f ff a2 00 08  ...*...+g.......
	0x00b0 0c 00 00 2c 00 00 00 00 93 a2 00 10 a3 a2 00 2f  ...,.........../
	0x00c0 a3 a2 00 38 df bf 00 00 63 bd 00 30 03 e0 00 08  ...8....c..0....
	0x00d0 00 00 00 00 00 00 00 00                          ........
	rel 20+4 t=R_CALLMIPS runtime.morestack_noctxt+0
	rel 176+4 t=R_CALLMIPS chars.sink+0
go:cuinfo.producer.chars SDWARFCUINFO dupok size=0 align=0x0
	0x0000 2d 4e 20 2d 6c                                   -N -l
go:cuinfo.packagename.chars SDWARFCUINFO dupok size=0 align=0x0
	0x0000 63 68 61 72 73                                   chars
runtime.memequal64·f SRODATA dupok size=8 align=0x0
	0x0000 00 00 00 00 00 00 00 00                          ........
	rel 0+8 t=R_ADDR runtime.memequal64+0
runtime.gcbits.0100000000000000 SRODATA dupok size=8 align=0x8
	0x0000 01 00 00 00 00 00 00 00                          ........
type:.namedata.*[16]uint8- SRODATA dupok size=12 align=0x1
	0x0000 00 0a 2a 5b 31 36 5d 75 69 6e 74 38              ..*[16]uint8
type:.eqfunc.M16 SRODATA dupok size=16 align=0x0
	0x0000 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10  ................
	rel 0+8 t=R_ADDR runtime.memequal_varlen+0
runtime.gcbits. SRODATA dupok size=0 align=0x8
type:[16]uint8 SRODATA dupok size=72 align=0x8
	0x0000 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00 00  ................
	0x0010 49 d0 eb aa 0a 01 01 11 00 00 00 00 00 00 00 00  I...............
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0040 00 00 00 00 00 00 00 10                          ........
	rel 24+8 t=R_ADDR type:.eqfunc.M16+0
	rel 32+8 t=R_ADDR runtime.gcbits.+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[16]uint8-+0
	rel 44+4 t=RelocType(-32763) type:*[16]uint8+0
	rel 48+8 t=R_ADDR type:uint8+0
	rel 56+8 t=R_ADDR type:[]uint8+0
type:*[16]uint8 SRODATA dupok size=56 align=0x8
	0x0000 00 00 00 00 00 00 00 08 00 00 00 00 00 00 00 08  ................
	0x0010 2f bc 5d 27 28 08 08 16 00 00 00 00 00 00 00 00  /.]'(...........
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00                          ........
	rel 24+8 t=R_ADDR runtime.memequal64·f+0
	rel 32+8 t=R_ADDR runtime.gcbits.0100000000000000+0
	rel 40+4 t=R_ADDROFF type:.namedata.*[16]uint8-+0
	rel 48+8 t=R_ADDR type:[16]uint8+0
gclocals·kX4bwiXK7mpLFRO/ju1zqQ== SRODATA dupok size=10 align=0x4
	0x0000 00 00 00 02 00 00 00 01 01 00                    ..........
gclocals·YeUK6n5S8X3IB0iLvWMeNg== SRODATA dupok size=8 align=0x4
	0x0000 00 00 00 02 00 00 00 00                          ........
chars.sink.arginfo1 SRODATA static dupok size=3 align=0x1
	0x0000 00 08 ff                                         ...
gclocals·NLxIdQ3ruFNQk7Per4isfw== SRODATA dupok size=8 align=0x4
	0x0000 00 00 00 01 00 00 00 00                          ........
