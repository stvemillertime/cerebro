chars.sink STEXT size=32 align=0x0 args=0x10 locals=0x0 funcid=0x0 leaf
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), LEAF|NOFRAME|ABIInternal, $-8-16
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0000 00000 (src/chars.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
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
	0x0000 10 00 a0 a3 08 00 a1 df 00 00 37 80 00 00 21 90  ..........7...!.
	0x0010 10 00 a1 a3 08 00 e0 03 00 00 00 00 00 00 00 00  ................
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
	0x0030 00048 (src/chars.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0030 00048 (src/chars.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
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
	0x0000 10 00 c1 df 2b 08 3d 00 06 00 20 14 00 00 00 00  ....+.=... .....
	0x0010 25 18 1f 00 05 00 00 0c 00 00 00 00 f8 ff 00 10  %...............
	0x0020 00 00 00 00 d0 ff bf ff d0 ff bd 63 00 00 bf ff  ...........c....
	0x0030 38 00 a0 a3 1f 00 a1 67 2e 00 a2 67 ff ff 21 64  8......g...g..!d
	0x0040 01 00 20 a0 01 00 21 64 fd ff 41 14 00 00 00 00  .. ...!d..A.....
	0x0050 6b 00 02 64 1f 00 a2 a3 65 00 02 64 20 00 a2 a3  k..d....e..d ...
	0x0060 72 00 03 64 21 00 a3 a3 6e 00 03 64 22 00 a3 a3  r..d!...n..d"...
	0x0070 23 00 a2 a3 6c 00 02 64 24 00 a2 a3 33 00 03 64  #...l..d$...3..d
	0x0080 25 00 a3 a3 32 00 03 64 26 00 a3 a3 2e 00 03 64  %...2..d&......d
	0x0090 27 00 a3 a3 64 00 03 64 28 00 a3 a3 29 00 a2 a3  '...d..d(...)...
	0x00a0 2a 00 a2 a3 2b 00 a0 a3 1f 00 a2 67 08 00 a2 ff  *...+......g....
	0x00b0 2c 00 00 0c 00 00 00 00 10 00 a2 93 2f 00 a2 a3  ,.........../...
	0x00c0 38 00 a2 a3 00 00 bf df 30 00 bd 63 08 00 e0 03  8.......0..c....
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
	0x0000 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ................
	rel 0+8 t=R_ADDR runtime.memequal_varlen+0
runtime.gcbits. SRODATA dupok size=0 align=0x8
type:[16]uint8 SRODATA dupok size=72 align=0x8
	0x0000 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0010 aa eb d0 49 0a 01 01 11 00 00 00 00 00 00 00 00  ...I............
	0x0020 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0030 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
	0x0040 10 00 00 00 00 00 00 00                          ........
	rel 24+8 t=R_ADDR type:.eqfunc.M16+0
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
