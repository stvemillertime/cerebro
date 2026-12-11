long.sink STEXT nosplit size=33 align=0x0 args=0x8 locals=0x10 funcid=0x0
	0x0000 00000 (src/long.go:7)	TEXT	long.sink(SB), NOSPLIT|ABIInternal, $16-8
	0x0000 00000 (src/long.go:7)	PUSHQ	BP
	0x0001 00001 (src/long.go:7)	MOVQ	SP, BP
	0x0004 00004 (src/long.go:7)	SUBQ	$8, SP
	0x0008 00008 (src/long.go:7)	FUNCDATA	$0, gclocals·wvjpxkknJ4nY1JtrArJJaw==(SB)
	0x0008 00008 (src/long.go:7)	FUNCDATA	$1, gclocals·J26BEvPExEQhJvjp9E8Whg==(SB)
	0x0008 00008 (src/long.go:7)	FUNCDATA	$5, long.sink.arginfo1(SB)
	0x0008 00008 (src/long.go:7)	MOVQ	AX, long.b+24(SP)
	0x000d 00013 (src/long.go:7)	MOVB	$0, long.~r0+7(SP)
	0x0012 00018 (src/long.go:7)	TESTB	AL, (AX)
	0x0014 00020 (src/long.go:7)	MOVBLZX	(AX), AX
	0x0017 00023 (src/long.go:7)	MOVB	AL, long.~r0+7(SP)
	0x001b 00027 (src/long.go:7)	ADDQ	$8, SP
	0x001f 00031 (src/long.go:7)	POPQ	BP
	0x0020 00032 (src/long.go:7)	RET
	0x0000 55 48 89 e5 48 83 ec 08 48 89 44 24 18 c6 44 24  UH..H...H.D$..D$
	0x0010 07 00 84 00 0f b6 00 88 44 24 07 48 83 c4 08 5d  ........D$.H...]
	0x0020 c3                                               .
long.Build STEXT size=229 align=0x0 args=0x0 locals=0x38 funcid=0x0
	0x0000 00000 (src/long.go:10)	TEXT	long.Build(SB), ABIInternal, $56-0
	0x0000 00000 (src/long.go:10)	CMPQ	SP, 16(R14)
	0x0004 00004 (src/long.go:10)	PCDATA	$0, $-2
	0x0004 00004 (src/long.go:10)	JLS	216
	0x000a 00010 (src/long.go:10)	PCDATA	$0, $-1
	0x000a 00010 (src/long.go:10)	PUSHQ	BP
	0x000b 00011 (src/long.go:10)	MOVQ	SP, BP
	0x000e 00014 (src/long.go:10)	SUBQ	$48, SP
	0x0012 00018 (src/long.go:10)	FUNCDATA	$0, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0012 00018 (src/long.go:10)	FUNCDATA	$1, gclocals·g5+hNtRBP6YXNjfog7aZjQ==(SB)
	0x0012 00018 (src/long.go:10)	MOVB	$0, long.~r0+14(SP)
	0x0017 00023 (src/long.go:11)	LEAQ	long.b+15(SP), CX
	0x001c 00028 (src/long.go:11)	MOVUPS	X15, (CX)
	0x0020 00032 (src/long.go:11)	MOVUPS	X15, 16(CX)
	0x0025 00037 (src/long.go:12)	MOVB	$47, long.b+15(SP)
	0x002a 00042 (src/long.go:13)	MOVB	$117, long.b+16(SP)
	0x002f 00047 (src/long.go:14)	MOVB	$115, long.b+17(SP)
	0x0034 00052 (src/long.go:15)	MOVB	$114, long.b+18(SP)
	0x0039 00057 (src/long.go:16)	MOVB	$47, long.b+19(SP)
	0x003e 00062 (src/long.go:17)	MOVB	$108, long.b+20(SP)
	0x0043 00067 (src/long.go:18)	MOVB	$111, long.b+21(SP)
	0x0048 00072 (src/long.go:19)	MOVB	$99, long.b+22(SP)
	0x004d 00077 (src/long.go:20)	MOVB	$97, long.b+23(SP)
	0x0052 00082 (src/long.go:21)	MOVB	$108, long.b+24(SP)
	0x0057 00087 (src/long.go:22)	MOVB	$47, long.b+25(SP)
	0x005c 00092 (src/long.go:23)	MOVB	$115, long.b+26(SP)
	0x0061 00097 (src/long.go:24)	MOVB	$104, long.b+27(SP)
	0x0066 00102 (src/long.go:25)	MOVB	$97, long.b+28(SP)
	0x006b 00107 (src/long.go:26)	MOVB	$114, long.b+29(SP)
	0x0070 00112 (src/long.go:27)	MOVB	$101, long.b+30(SP)
	0x0075 00117 (src/long.go:28)	MOVB	$47, long.b+31(SP)
	0x007a 00122 (src/long.go:29)	MOVB	$101, long.b+32(SP)
	0x007f 00127 (src/long.go:30)	MOVB	$120, long.b+33(SP)
	0x0084 00132 (src/long.go:31)	MOVB	$97, long.b+34(SP)
	0x0089 00137 (src/long.go:32)	MOVB	$109, long.b+35(SP)
	0x008e 00142 (src/long.go:33)	MOVB	$112, long.b+36(SP)
	0x0093 00147 (src/long.go:34)	MOVB	$108, long.b+37(SP)
	0x0098 00152 (src/long.go:35)	MOVB	$101, long.b+38(SP)
	0x009d 00157 (src/long.go:36)	MOVB	$47, long.b+39(SP)
	0x00a2 00162 (src/long.go:37)	MOVB	$99, long.b+40(SP)
	0x00a7 00167 (src/long.go:38)	MOVB	$111, long.b+41(SP)
	0x00ac 00172 (src/long.go:39)	MOVB	$110, long.b+42(SP)
	0x00b1 00177 (src/long.go:40)	MOVB	$102, long.b+43(SP)
	0x00b6 00182 (src/long.go:41)	MOVB	$105, long.b+44(SP)
	0x00bb 00187 (src/long.go:42)	MOVB	$103, long.b+45(SP)
	0x00c0 00192 (src/long.go:43)	LEAQ	long.b+15(SP), AX
	0x00c5 00197 (src/long.go:43)	PCDATA	$1, $0
	0x00c5 00197 (src/long.go:43)	CALL	long.sink(SB)
	0x00ca 00202 (src/long.go:43)	MOVB	AL, long..autotmp_2+47(SP)
	0x00ce 00206 (src/long.go:43)	MOVB	AL, long.~r0+14(SP)
	0x00d2 00210 (src/long.go:43)	ADDQ	$48, SP
	0x00d6 00214 (src/long.go:43)	POPQ	BP
	0x00d7 00215 (src/long.go:43)	RET
	0x00d8 00216 (src/long.go:43)	NOP
	0x00d8 00216 (src/long.go:10)	PCDATA	$1, $-1
	0x00d8 00216 (src/long.go:10)	PCDATA	$0, $-2
	0x00d8 00216 (src/long.go:10)	CALL	runtime.morestack_noctxt(SB)
	0x00dd 00221 (src/long.go:10)	PCDATA	$0, $-1
	0x00dd 00221 (src/long.go:10)	NOP
	0x00e0 00224 (src/long.go:10)	JMP	0
	0x0000 49 3b 66 10 0f 86 ce 00 00 00 55 48 89 e5 48 83  I;f.......UH..H.
	0x0010 ec 30 c6 44 24 0e 00 48 8d 4c 24 0f 44 0f 11 39  .0.D$..H.L$.D..9
	0x0020 44 0f 11 79 10 c6 44 24 0f 2f c6 44 24 10 75 c6  D..y..D$./.D$.u.
	0x0030 44 24 11 73 c6 44 24 12 72 c6 44 24 13 2f c6 44  D$.s.D$.r.D$./.D
	0x0040 24 14 6c c6 44 24 15 6f c6 44 24 16 63 c6 44 24  $.l.D$.o.D$.c.D$
	0x0050 17 61 c6 44 24 18 6c c6 44 24 19 2f c6 44 24 1a  .a.D$.l.D$./.D$.
	0x0060 73 c6 44 24 1b 68 c6 44 24 1c 61 c6 44 24 1d 72  s.D$.h.D$.a.D$.r
	0x0070 c6 44 24 1e 65 c6 44 24 1f 2f c6 44 24 20 65 c6  .D$.e.D$./.D$ e.
	0x0080 44 24 21 78 c6 44 24 22 61 c6 44 24 23 6d c6 44  D$!x.D$"a.D$#m.D
	0x0090 24 24 70 c6 44 24 25 6c c6 44 24 26 65 c6 44 24  $$p.D$%l.D$&e.D$
	0x00a0 27 2f c6 44 24 28 63 c6 44 24 29 6f c6 44 24 2a  '/.D$(c.D$)o.D$*
	0x00b0 6e c6 44 24 2b 66 c6 44 24 2c 69 c6 44 24 2d 67  n.D$+f.D$,i.D$-g
	0x00c0 48 8d 44 24 0f e8 00 00 00 00 88 44 24 2f 88 44  H.D$.......D$/.D
	0x00d0 24 0e 48 83 c4 30 5d c3 e8 00 00 00 00 0f 1f 00  $.H..0].........
	0x00e0 e9 1b ff ff ff                                   .....
	rel 198+4 t=R_CALL long.sink+0
	rel 217+4 t=R_CALL runtime.morestack_noctxt+0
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
