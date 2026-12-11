chars.sink STEXT nosplit size=33 align=0x0 args=0x8 locals=0x10 funcid=0x0
	0x0000 00000 (src/chars.go:7)	TEXT	chars.sink(SB), NOSPLIT|ABIInternal, $16-8
	0x0000 00000 (src/chars.go:7)	PUSHQ	BP
	0x0001 00001 (src/chars.go:7)	MOVQ	SP, BP
	0x0004 00004 (src/chars.go:7)	SUBQ	$8, SP
	0x0008 00008 (src/chars.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0008 00008 (src/chars.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0008 00008 (src/chars.go:7)	FUNCDATA	$5, chars.sink.arginfo1(SB)
	0x0008 00008 (src/chars.go:7)	MOVQ	AX, chars.b+24(SP)
	0x000d 00013 (src/chars.go:7)	MOVB	$0, chars.~r0+7(SP)
	0x0012 00018 (src/chars.go:7)	TESTB	AL, (AX)
	0x0014 00020 (src/chars.go:7)	MOVBLZX	(AX), AX
	0x0017 00023 (src/chars.go:7)	MOVB	AL, chars.~r0+7(SP)
	0x001b 00027 (src/chars.go:7)	ADDQ	$8, SP
	0x001f 00031 (src/chars.go:7)	POPQ	BP
	0x0020 00032 (src/chars.go:7)	RET
	0x0000 55 48 89 e5 48 83 ec 08 48 89 44 24 18 c6 44 24  UH..H...H.D$..D$
	0x0010 07 00 84 00 0f b6 00 88 44 24 07 48 83 c4 08 5d  ........D$.H...]
	0x0020 c3                                               .
chars.Build STEXT size=124 align=0x0 args=0x0 locals=0x28 funcid=0x0
	0x0000 00000 (src/chars.go:10)	TEXT	chars.Build(SB), ABIInternal, $40-0
	0x0000 00000 (src/chars.go:10)	CMPQ	SP, 16(R14)
	0x0004 00004 (src/chars.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/chars.go:10)	JLS	117
	0x0006 00006 (src/chars.go:10)	PCDATA	$0, $-1
	0x0006 00006 (src/chars.go:10)	PUSHQ	BP
	0x0007 00007 (src/chars.go:10)	MOVQ	SP, BP
	0x000a 00010 (src/chars.go:10)	SUBQ	$32, SP
	0x000e 00014 (src/chars.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/chars.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x000e 00014 (src/chars.go:10)	MOVB	$0, chars.~r0+14(SP)
	0x0013 00019 (src/chars.go:11)	LEAQ	chars.b+15(SP), CX
	0x0018 00024 (src/chars.go:11)	MOVUPS	X15, (CX)
	0x001c 00028 (src/chars.go:12)	MOVB	$107, chars.b+15(SP)
	0x0021 00033 (src/chars.go:13)	MOVB	$101, chars.b+16(SP)
	0x0026 00038 (src/chars.go:14)	MOVB	$114, chars.b+17(SP)
	0x002b 00043 (src/chars.go:15)	MOVB	$110, chars.b+18(SP)
	0x0030 00048 (src/chars.go:16)	MOVB	$101, chars.b+19(SP)
	0x0035 00053 (src/chars.go:17)	MOVB	$108, chars.b+20(SP)
	0x003a 00058 (src/chars.go:18)	MOVB	$51, chars.b+21(SP)
	0x003f 00063 (src/chars.go:19)	MOVB	$50, chars.b+22(SP)
	0x0044 00068 (src/chars.go:20)	MOVB	$46, chars.b+23(SP)
	0x0049 00073 (src/chars.go:21)	MOVB	$100, chars.b+24(SP)
	0x004e 00078 (src/chars.go:22)	MOVB	$108, chars.b+25(SP)
	0x0053 00083 (src/chars.go:23)	MOVB	$108, chars.b+26(SP)
	0x0058 00088 (src/chars.go:24)	MOVB	$0, chars.b+27(SP)
	0x005d 00093 (src/chars.go:25)	LEAQ	chars.b+15(SP), AX
	0x0062 00098 (src/chars.go:25)	PCDATA	$1, $0
	0x0062 00098 (src/chars.go:25)	CALL	chars.sink(SB)
	0x0067 00103 (src/chars.go:25)	MOVB	AL, chars..autotmp_2+31(SP)
	0x006b 00107 (src/chars.go:25)	MOVB	AL, chars.~r0+14(SP)
	0x006f 00111 (src/chars.go:25)	ADDQ	$32, SP
	0x0073 00115 (src/chars.go:25)	POPQ	BP
	0x0074 00116 (src/chars.go:25)	RET
	0x0075 00117 (src/chars.go:25)	NOP
	0x0075 00117 (src/chars.go:10)	PCDATA	$1, $-1
	0x0075 00117 (src/chars.go:10)	PCDATA	$0, $-2
	0x0075 00117 (src/chars.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x007a 00122 (src/chars.go:10)	PCDATA	$0, $-1
	0x007a 00122 (src/chars.go:10)	JMP	0
	0x0000 49 3b 66 10 76 6f 55 48 89 e5 48 83 ec 20 c6 44  I;f.voUH..H.. .D
	0x0010 24 0e 00 48 8d 4c 24 0f 44 0f 11 39 c6 44 24 0f  $..H.L$.D..9.D$.
	0x0020 6b c6 44 24 10 65 c6 44 24 11 72 c6 44 24 12 6e  k.D$.e.D$.r.D$.n
	0x0030 c6 44 24 13 65 c6 44 24 14 6c c6 44 24 15 33 c6  .D$.e.D$.l.D$.3.
	0x0040 44 24 16 32 c6 44 24 17 2e c6 44 24 18 64 c6 44  D$.2.D$...D$.d.D
	0x0050 24 19 6c c6 44 24 1a 6c c6 44 24 1b 00 48 8d 44  $.l.D$.l.D$..H.D
	0x0060 24 0f e8 00 00 00 00 88 44 24 1f 88 44 24 0e 48  $.......D$..D$.H
	0x0070 83 c4 20 5d c3 e8 00 00 00 00 eb 84              .. ]........
	rel 99+4 t=R_CALL chars.sink+0
	rel 118+4 t=R_CALL runtime.morestack_noctxt+0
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
