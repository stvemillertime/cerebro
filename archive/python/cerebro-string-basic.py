#!/usr/bin/env python3
import binascii
import sys, string, struct
import argparse
import re

'''
.d88b 8888 888b. 8888 888b. 888b. .d88b.
8P    8www 8  .8 8www 8wwwP 8  .8 8P  Y8
8b    8    8wwK' 8    8   b 8wwK' 8b  d8
`Y88P 8888 8  Yb 8888 888P' 8  Yb `Y88P'

This is Cerebro "String", a quick and simple script to take a single input string and spit out mutations in YARA friendly format.

LEGACY: this script is kept for reference. Cerebro 2 (packages/) supersedes it.

Example input: a string such as "VirtualAlloc"
Example output: a list of mutations of those strings such as $VirtualAlloc_flipflop = "iVtrauAllcol" nocase

Usage:

python3 cerebro-string-basic.py -s kernel32.dll -m frenchstack
python3 cerebro-string-basic.py --str GetCurrentProcess --mut hex
python3 cerebro-string-basic.py -s IsDebuggerPresent --mut all


Thanks to contributions from: @notareverser, @bitsofbinary, @glesnewich
'''

#### identifiers

_used_identifiers = set()
_emitted_values = set()

def clean_identifier(thing, sep=''):
    # ASCII-only: Python 3's \W keeps unicode letters, which are not valid in YARA identifiers.
    return re.sub(r'[^A-Za-z0-9_]+', sep, thing.strip())

def unique_identifier(ident):
    # Different inputs can sanitize to the same identifier (kernel32.dll / kernel32dll);
    # suffix with a counter so the rule still compiles.
    candidate = ident
    n = 2
    while candidate in _used_identifiers:
        candidate = '{}_{}'.format(ident, n)
        n += 1
    _used_identifiers.add(candidate)
    return candidate

def yara_escape(thing):
    # Escape a str for a YARA text string. Non-printable chars (e.g. the NULs in the
    # stackpush variants) become \xNN.
    out = []
    for c in thing:
        o = ord(c)
        if c == '\\':
            out.append('\\\\')
        elif c == '"':
            out.append('\\"')
        elif 0x20 <= o < 0x7f:
            out.append(c)
        elif o < 0x100:
            out.append('\\x{:02x}'.format(o))
        else:
            out.append(''.join('\\x{:02x}'.format(b) for b in c.encode('utf-8')))
    return ''.join(out)

#### frenchstack

# frenchstack stuff below courtesy of @notareverser https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca

def strToHex(strval): return ''.join(list(map(lambda k: '{:02x}'.format(ord(k)), strval)))
def bufToHex(bval): return ''.join(list(map(lambda k: '{:02x}'.format(k), bval)))

def doPrototype(proto, _strval):
    strval = bytearray(_strval.encode())
    v = []
    for s in strval: v.append(proto.format(s))
    return ' '.join(v)

def generateSmallStack(strval):
    return '   $smallStack = {' + doPrototype('c6(45|4424)??{:02x}', strval) +'}'

def generateLargeStack(strval):
    return '   $largeStack = {' + doPrototype('c7(45|85)[1-4]{:02x}000000', strval) + '}'

def generateRegister(strval):
    return '   $register = {'+ doPrototype('b?{:02x}000000 6689????', strval) + '}'

def generateDword(_strval):
    # mov dword [ebp+d], imm32 for each 4-byte chunk. The immediate is stored little-endian,
    # so the bytes in the instruction are the string bytes in order (not the dword value).
    # A 2-byte tail is mov word (66 c7 ...), a 1-byte tail is mov byte (c6 ...).
    # No leading jump: YARA-X rejects a hex string that starts with [x-y].
    strval = bytearray(_strval.encode())
    numDwords = int(len(strval)/4)
    remainder = len(strval) - (numDwords*4)

    values = []
    for x in range(numDwords):
        values.append('c7(45|85)[1-4]' + bufToHex(strval[4*x:4*x+4]))
    tail = strval[4*numDwords:]
    if remainder >= 2:
        values.append('66c7(45|85)[1-4]' + bufToHex(tail[:2]))
        tail = tail[2:]
    if len(tail) == 1:
        values.append('c6(45|85)[1-4]' + bufToHex(tail))

    return '   $dword = {'+(' '.join(values))+ '}'

def generatePushPop(strval):
    return ('   $pushpop = {'+
            doPrototype('6a{:02x}5? ', strval[0]) +
            doPrototype('6a{:02x} 6689????5?', strval[1:-1]) + '}')

def generateCallOverString(strval):
    return ('   $callOverString = {e8'+
            bufToHex(struct.pack("<L", len(strval))) +
            strToHex(strval) + '5? }')

def fixName(strval):
    result = []
    valid = string.ascii_letters + string.digits + '_'
    for s in strval:
        result.append('_' if s not in valid else s)
    return ''.join(result)

def make_frenchstack_strings(strval):
    nl = '\n'
    clauses = []
    clauses.append("rule ttp_mut_stack_french_{}".format(fixName(strval)))
    clauses.append("{")
    clauses.append("\tstrings:")

    clauses.append(generateSmallStack(strval)+nl)
    clauses.append(generateLargeStack(strval)+nl)
    clauses.append(generateRegister(strval)+nl)
    clauses.append(generateDword(strval)+nl)
    if len(strval) >= 2:
        clauses.append(generatePushPop(strval)+nl)
    clauses.append(generateCallOverString(strval)+nl)

    clauses.append("\tcondition:")
    clauses.append("\t\tany of them")
    clauses.append("}")

    print(nl.join(clauses)+nl+nl)


#### bobstack

# bobstack stuff below courtesy of @bitsofbinary https://bitsofbinary.github.io/blog/100-days-of-yara-2023/acidbox-challenge/#day-95---acidbox---main-worker-dll-technique---seloaddriverprivilege-stack-string---part-2


def make_bobstack_strings(thing):
    api_name = thing
    clean_str = clean_identifier(thing, '_')
    one_byte_strs = []
    two_byte_strs = []
    four_byte_strs = []
    seen = set()

    def add(bucket, prefix, chars, opcode):
        # Dedupe on value; give each distinct value a unique identifier
        # (e.g. "." and "-" both sanitize to "_").
        hexbytes = binascii.hexlify(chars.encode(), ' ').decode()
        if (opcode, hexbytes) in seen:
            return
        seen.add((opcode, hexbytes))
        ident = unique_identifier('{}_{}_stack'.format(prefix, clean_identifier(chars, '_')))
        bucket.append('${} = {{{} {}}}'.format(ident, opcode, hexbytes))

    for c in api_name:
        add(one_byte_strs, 'one_byte_mov', c, 'C6 44 24 ??')

    for i in range(0, len(api_name)-1):
        add(two_byte_strs, 'two_byte_mov', api_name[i:i+2], '66 C7 44 24 ??')

    for i in range(0, len(api_name)-3):
        add(four_byte_strs, 'four_byte_mov', api_name[i:i+4], 'C7 44 24 ??')

    print("rule ttp_mut_stack_bob_"+clean_str+" {")
    print("\tstrings: ")
    for s in one_byte_strs + two_byte_strs + four_byte_strs:
        print("\t",s)

    if four_byte_strs:
        print('''
    condition:
        for any of ($four_byte_*) : (
            any of ($one_byte_*, $two_byte_*) at @+8
        )
}''')
    else:
        # Fewer than 4 chars: there are no $four_byte_* patterns to anchor on.
        print('''
    condition:
        any of them
}''')



####

def make_rot13_strings(thing):
    rot13 = str.maketrans(
    'ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz',
    'NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm')
    return thing.translate(rot13)

def make_flipflop_strings(thing):
    s = thing
    return ''.join([ s[x:x+2][::-1] for x in range(0, len(s), 2) ])

def make_reverse_strings(thing):
    return thing[::-1]

def make_hex_encoded_strings(thing):
    # Hex encoding courtesy of @greglesnewich
    return thing.encode('utf-8').hex()

def make_dec_encoded_strings(thing):
    return ' '.join(str(ord(i)) for i in thing)

def make_fallchill_strings(thing):
    # Lifted from the LIFARS paper on FALLCHILL (2021, https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf), which is
    # no longer online and is not in the Wayback Machine.
    # Lowercase a-z inclusive maps to 0xdb - c (a<->z, b<->y, ...).
    s = ''
    for c in thing:
        b = ord(c)
        if 0x61 <= b <= 0x7a:
            s = s + chr(0xdb - b)
        else:
            s = s + c
    return s

def _stackpush_chunks(thing):
    n = 4
    out = [(thing[i:i+n]) for i in range(0, len(thing), n)]
    out.reverse()
    return out

def make_stackpush_strings(thing):
    # push imm32 (0x68 'h') per 4-byte chunk, last chunk first. An unaligned last chunk
    # is padded with unknown bytes, so only the full-chunk pushes are emitted.
    out = _stackpush_chunks(thing)
    if len(thing) % 4 and len(out) > 1:
        out = out[1:]
    return 'h' + 'h'.join(out)

def _stackpush_terminated(thing, nulls):
    # Model the real push sequence for a string followed by `nulls` NUL bytes:
    # an unaligned last chunk is zero-padded inside its own push; if that padding is
    # too short (or the string is dword-aligned) the terminator is a separate push 0 (6a 00, 'j\x00').
    out = _stackpush_chunks(thing)
    rem = len(thing) % 4
    prefix = ''
    if rem:
        out[0] = out[0] + '\x00' * (4 - rem)
    if rem == 0 or (4 - rem) < nulls:
        prefix = 'j\x00'
    return prefix + 'h' + 'h'.join(out)

def make_stackpush_nullterm(thing):
    return _stackpush_terminated(thing, 1)

def make_stackpush_doublenullterm(thing):
    return _stackpush_terminated(thing, 2)

def make_hex_mov_epb(thing):
    t = "c645??"
    return ''.join(t + '{:02x}'.format(b) for b in thing.encode('utf-8'))

# Add additional custom mutation functions ^ do things like reverse strings in diff formats, camel case, custom b64, b62, etc etc.


def assemble_output(clean_str,mut_type,mutated_str):
    # Use this function to change how you prefer things to be formatted in the output.
    # If you're feeling spunky maybe do a couple of versions, nocase ascii wide, xor, base64 base64 wide and so forth.
    if "_hex_" in mut_type and not "_hex_enc_str" in mut_type:
        value = "{" + mutated_str + "}"
    elif "_stackpush" in mut_type:
        # Case-sensitive: nocase would also let the 'h' (0x68 PUSH) match 'H' (0x48).
        value = "\"" + yara_escape(mutated_str) + "\" ascii"
    else: 
        value = "\"" + yara_escape(mutated_str) + "\" nocase"
    # Identical values (e.g. stackpushnull == stackpushdoublenull on dword-aligned input)
    # trigger YARA-X's duplicate_pattern_value warning; emit each value once.
    if value in _emitted_values:
        return
    _emitted_values.add(value)
    print("\t$" + unique_identifier(clean_str + mut_type) + " = " + value)

def main_active(args = sys.argv[1:]):

    parser = argparse.ArgumentParser(prog = "cerebro-string-basic.py", description="Cerebro is a script for finding mutants. This takes a single string and dumps you out mutations of strings in YARA friendly formats. Beware, case sensitive inputs may yield less-than-optimal outputs.")

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-s','--str', type=str, help='Single string to mutate.')

    # Mutation selection choices.
    parser.add_argument('-m','--mut','--mutation', choices=['flipflop','reverse','stackpush','stackpushnull','stackpushdoublenull','hex','decimal','movebp','rot13','fallchill','all','frenchstack','bobstack'], type=str, required=True)

    args = parser.parse_args(args)

    if not args.str:
        parser.error("--str must not be empty")

    clean_str = clean_identifier(args.str)
    in_string = args.str
    mutation = args.mut

    simple = {
        "flipflop": ("_flipflop", make_flipflop_strings),
        "reverse": ("_reverse", make_reverse_strings),
        "hex": ("_hex_enc_str", make_hex_encoded_strings),
        "decimal": ("_decimal", make_dec_encoded_strings),
        "fallchill": ("_fallchill", make_fallchill_strings),
        "stackpush": ("_stackpush", make_stackpush_strings),
        "stackpushnull": ("_stackpushnull", make_stackpush_nullterm),
        "stackpushdoublenull": ("_stackpushdoublenull", make_stackpush_doublenullterm),
        "movebp": ("_hex_movebp", make_hex_mov_epb),
        "rot13": ("_rot13", make_rot13_strings),
    }

    print("\n")
    if mutation in simple:
        mut_type, func = simple[mutation]
        assemble_output(clean_str, mut_type, func(in_string))
    elif mutation == "bobstack":
        make_bobstack_strings(in_string) #thank you @bitsofbinary!
    elif mutation == "frenchstack":
        make_frenchstack_strings(in_string) #thank you @notareverser!
    elif mutation == "all": #everything *but* frenchstack / bobstack
        for mut_type, func in simple.values():
            assemble_output(clean_str, mut_type, func(in_string))

#### main main

if __name__ == '__main__':
    main_active()
