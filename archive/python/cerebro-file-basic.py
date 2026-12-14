#!/usr/bin/env python3
import sys
import argparse
import re

'''
.d88b 8888 888b. 8888 888b. 888b. .d88b. 
8P    8www 8  .8 8www 8wwwP 8  .8 8P  Y8 
8b    8    8wwK' 8    8   b 8wwK' 8b  d8 
`Y88P 8888 8  Yb 8888 888P' 8  Yb `Y88P' 
                                         
This is Cerebro, a quick and simple script to take a list of strings and spit out mutations in YARA friendly format.

Example input: a text file containing a list of strings such as "VirtualAlloc"
Example output: a list of mutations of those strings such as $VirtualAlloc_flipflop = "iVtrauAllcol" nocase

LEGACY: this script is kept for reference. Cerebro 2 (packages/) supersedes it.

'''
  
_used_identifiers = set()
_emitted_values = set()

def clean_identifier(thing):
    # ASCII-only: Python 3's \W keeps unicode letters, which are not valid in YARA identifiers.
    return re.sub(r'[^A-Za-z0-9_]+', '', thing.strip())

def unique_identifier(ident):
    # kernel32.dll and kernel32dll both sanitize to kernel32dll; suffix so the rule compiles.
    candidate = ident
    n = 2
    while candidate in _used_identifiers:
        candidate = '{}_{}'.format(ident, n)
        n += 1
    _used_identifiers.add(candidate)
    return candidate

def yara_escape(thing):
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

def make_stackpush_strings(thing):
    # push imm32 (0x68 'h') per 4-byte chunk, last chunk first. An unaligned last chunk
    # is padded with unknown bytes, so only the full-chunk pushes are emitted.
    n = 4
    out = [(thing[i:i+n]) for i in range(0, len(thing), n)]
    out.reverse()
    if len(thing) % 4 and len(out) > 1:
        out = out[1:]
    return 'h' + 'h'.join(out)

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

def make_hex_mov_epb(thing):
    t = "c645??"
    return ''.join(t + '{:02x}'.format(b) for b in thing.encode('utf-8'))

# Add additional custom mutation functions ^ do things like reverse strings in diff formats, camel case, custom b64, b62, etc etc. 


def assemble_output(clean_str,mut_type,mutated_str):
    # Use this function to change how you prefer things to be formatted in the output. 
    # If you're feeling spunky maybe do a couple of versions, nocase ascii wide, xor, base64 base64 wide and so forth.
    if "hex" in mut_type and not "_hex_enc_str" in mut_type:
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
    
    parser = argparse.ArgumentParser(prog = "cerebro.py", description="Cerebro is a script for finding mutants. This takes a file of newline separated strings and dump you out mutations of strings in YARA friendly formats. Beware, case sensitive inputs may yield less-than-optimal outputs.")

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-f','--file', type=argparse.FileType('r'), help='Single file to read.')
   
    #Mutation selection choices.
    parser.add_argument('-m','--mut','--mutation', choices=['flipflop','stackpush','reverse','fallchill','hex', 'decimal','movebp'], type=str, required=True)

    args = parser.parse_args(args)

    mutations = {
        "flipflop": ("_flipflop", make_flipflop_strings),
        "stackpush": ("_stackpush", make_stackpush_strings),
        "reverse": ("_reverse", make_reverse_strings),
        "fallchill": ("_fallchill", make_fallchill_strings),
        "hex": ("_hex_enc_str", make_hex_encoded_strings),
        "decimal": ("_decimal", make_dec_encoded_strings),
        "movebp": ("_hex_movebp", make_hex_mov_epb),
    }
    mut_type, func = mutations[args.mut]

    print("\n")
    with args.file:
        for line in args.file:
            in_string = line.strip()
            if not in_string:
                continue
            assemble_output(clean_identifier(in_string), mut_type, func(in_string))
    print("\n")

#### main main

if __name__ == '__main__':
    main_active()
