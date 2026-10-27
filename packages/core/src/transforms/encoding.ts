// Tier 2 — text encodings. Each turns bytes into the ASCII text a script, config or
// document would carry (hex dumps, char-code arrays, entity escapes, baseN).
import type { BytesTransform, ParamSpec, Params, Variant } from './types.ts';
import { str } from './params.ts';
import { STD_B64, latin1 } from '../bytes.ts';

const text = (bytes: Uint8Array) => String.fromCharCode(...bytes);
const hx = (b: number, upper: boolean, width = 2) => {
  const h = b.toString(16).padStart(width, '0');
  return upper ? h.toUpperCase() : h;
};
const isUpper = (p: Params) => str(p, 'case') === 'upper';

/** Every integer in the text, in order (decimal unless `radix` is 16/8). */
const numbers = (s: string, re: RegExp, radix = 10) => Uint8Array.from([...s.matchAll(re)].map((m) => parseInt(m[1]!, radix)));

const caseParam: ParamSpec = { name: 'case', type: 'enum', description: 'Hex digit case', values: ['lower', 'upper'], default: 'lower' };
const sepParam: ParamSpec = { name: 'sep', type: 'enum', description: 'Separator: comma (`,`) or commaspace (`, `)', values: ['comma', 'commaspace'], default: 'comma' };
const spacesParam: ParamSpec = { name: 'spaces', type: 'bool', description: 'Spaces around the concatenation operator', default: false };
const modeParam = (offsets: number): ParamSpec => ({
  name: 'mode',
  type: 'enum',
  description: `offsets: one pattern per alignment (${offsets}), trimmed to the characters the value fully determines, for a value embedded in a larger encoded blob. whole: the exact encoding of the value alone, with padding.`,
  values: ['offsets', 'whole'],
  default: 'offsets',
});

const enc = (t: Omit<BytesTransform, 'kind' | 'tier' | 'family' | 'refs'> & { refs?: string[] }): BytesTransform => ({ kind: 'bytes', tier: 2, family: 'encoding', refs: [], ...t });

const HEX_STYLES: Record<string, [prefix: string, sep: string]> = {
  plain: ['', ''],
  space: ['', ' '],
  xesc: ['\\x', ''],
  '0x': ['0x', ','],
  '0xs': ['0x', ', '],
  percent: ['%', ''],
};

const hexText = (input: Uint8Array, style: string, upper: boolean) => {
  const [prefix, sep] = HEX_STYLES[style]!;
  return latin1(Array.from(input, (b) => prefix + hx(b, upper)).join(sep));
};
const hexDecode = (output: Uint8Array) => {
  const digits = text(output).replace(/0x|\\x|%|[\s,]/gi, '');
  return Uint8Array.from(digits.match(/../g) ?? [], (h) => parseInt(h, 16));
};

// ---- bit-stream base-N (base64, base32) at every alignment ----

function bitChars(data: Uint8Array, bits: number, alphabet: string, from: number, to: number): string {
  let s = '';
  for (let i = from; i < to; i++) {
    let v = 0;
    for (let k = 0; k < bits; k++) {
      const bit = i * bits + k;
      const byte = data[bit >> 3] ?? 0;
      v = (v << 1) | ((byte >> (7 - (bit & 7))) & 1);
    }
    s += alphabet[v]!;
  }
  return s;
}

/** For alignment `o`: the index of the first char that only depends on the value, and the bit phase into the value. */
const firstChar = (o: number, bits: number) => Math.ceil((8 * o) / bits);

function bitOffsets(input: Uint8Array, bits: number, groupBytes: number, alphabet: string): Variant[] {
  const out: Variant[] = [];
  for (let o = 0; o < groupBytes; o++) {
    const data = new Uint8Array(o + input.length);
    data.set(input, o);
    const from = firstChar(o, bits);
    const to = Math.floor((8 * (o + input.length)) / bits);
    if (to > from) out.push({ bytes: latin1(bitChars(data, bits, alphabet, from, to)), variant: `o${o}` });
  }
  return out;
}

function bitWhole(input: Uint8Array, bits: number, groupChars: number, alphabet: string): Uint8Array {
  let s = bitChars(input, bits, alphabet, 0, Math.ceil((8 * input.length) / bits));
  while (s.length % groupChars) s += '=';
  return latin1(s);
}

/** Decode a bit-stream base-N text starting at value bit `phase`; returns the whole bytes it covers. */
function bitDecode(output: Uint8Array, bits: number, alphabet: string, phase: number): Uint8Array {
  const chars = text(output).replace(/=+$/, '');
  const stream: number[] = [];
  for (const c of chars) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error(`invalid character ${JSON.stringify(c)}`);
    for (let k = bits - 1; k >= 0; k--) stream.push((v >> k) & 1);
  }
  const skip = (8 - (phase % 8)) % 8;
  const out: number[] = [];
  for (let i = skip; i + 8 <= stream.length; i += 8) out.push(stream.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  return Uint8Array.from(out);
}

const offsetOf = (variant: string | undefined) => (variant ? Number(variant.slice(1)) : 0);

function bitBase(id: string, label: string, bits: number, groupBytes: number, groupChars: number, alphabet: string, extra: Partial<BytesTransform>): BytesTransform {
  return enc({
    id,
    label,
    description: '',
    params: [modeParam(groupBytes)],
    caseSensitive: true,
    partialDecode: true,
    examples: [],
    apply: (input, p) => (str(p, 'mode') === 'whole' ? [{ bytes: bitWhole(input, bits, groupChars, alphabet) }] : bitOffsets(input, bits, groupBytes, alphabet)),
    decode: (output, p, variant) => {
      if (str(p, 'mode') === 'whole') return bitDecode(output, bits, alphabet, 0);
      const o = offsetOf(variant);
      return bitDecode(output, bits, alphabet, firstChar(o, bits) * bits - 8 * o);
    },
    ...extra,
  });
}

// ---- ascii85 (Adobe/btoa alphabet `!`–`u`, `z` for an all-zero group) ----

function a85Group(g: Uint8Array): string {
  let n = ((g[0]! << 24) | (g[1]! << 16) | (g[2]! << 8) | g[3]!) >>> 0;
  const c = new Array<string>(5);
  for (let i = 4; i >= 0; i--) {
    c[i] = String.fromCharCode(33 + (n % 85));
    n = Math.floor(n / 85);
  }
  return c.join('');
}

function a85Whole(input: Uint8Array): string {
  let s = '';
  for (let i = 0; i < input.length; i += 4) {
    const g = new Uint8Array(4);
    g.set(input.subarray(i, i + 4));
    const n = Math.min(4, input.length - i);
    if (n === 4 && g.every((b) => b === 0)) s += 'z';
    else s += a85Group(g).slice(0, n + 1);
  }
  return s;
}

function a85Decode(output: Uint8Array): Uint8Array {
  const chars = text(output).replace(/z/g, '!!!!!');
  const out: number[] = [];
  for (let i = 0; i < chars.length; i += 5) {
    const chunk = chars.slice(i, i + 5);
    let n = 0;
    for (const c of chunk.padEnd(5, 'u')) {
      const v = c.charCodeAt(0) - 33;
      if (v < 0 || v > 84) throw new Error(`invalid ascii85 character ${JSON.stringify(c)}`);
      n = n * 85 + v;
    }
    const bytes = [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
    out.push(...bytes.slice(0, chunk.length - 1));
  }
  return Uint8Array.from(out);
}

// ---- base58 (Bitcoin alphabet; whole value only, it is not positional) ----

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function b58(input: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of input) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i]! << 8;
      digits[i] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let zeros = 0;
  while (zeros < input.length && input[zeros] === 0) zeros++;
  return '1'.repeat(zeros) + digits.reverse().map((d) => B58[d]).join('');
}

function b58Decode(output: Uint8Array): Uint8Array {
  const bytes: number[] = [];
  const s = text(output);
  for (const c of s) {
    let carry = B58.indexOf(c);
    if (carry < 0) throw new Error(`invalid base58 character ${JSON.stringify(c)}`);
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i]! * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let zeros = 0;
  while (s[zeros] === '1') zeros++;
  return Uint8Array.from([...new Array<number>(zeros).fill(0), ...bytes.reverse()]);
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const encodingTransforms: BytesTransform[] = [
  enc({
    id: 'hex',
    label: 'hex text',
    description:
      'Hex digits as text. style: plain (4b65), space (4b 65), xesc (\\x4b\\x65), 0x (0x4b,0x65), 0xs (0x4b, 0x65), percent (%4b%65). Add nocase to match either digit case.',
    story: 'Here the strings appear hex-encoded as text, as in scripts, configs and shellcode dumps.',
    refs: ['https://twitter.com/greglesnewich'],
    credits: ['Greg Lesnewich'],
    params: [{ name: 'style', type: 'enum', description: 'Digit prefix and separator', values: Object.keys(HEX_STYLES), default: 'plain' }, caseParam],
    examples: [
      { input: 'Hi!', output: '486921' },
      { input: 'Hi!', params: { style: 'space', case: 'upper' }, output: '48 69 21' },
      { input: 'kern', params: { style: 'xesc' }, output: '\\x6b\\x65\\x72\\x6e' },
      { input: 'kern', params: { style: '0x' }, output: '0x6b,0x65,0x72,0x6e' },
      { input: 'kern', params: { style: '0xs', case: 'upper' }, output: '0x6B, 0x65, 0x72, 0x6E' },
      { input: 'kern', params: { style: 'percent' }, output: '%6b%65%72%6e' },
    ],
    apply: (input, p) => [{ bytes: hexText(input, str(p, 'style') ?? 'plain', isUpper(p)) }],
    decode: hexDecode,
  }),
  enc({
    id: 'xesc',
    label: '\\xNN escapes',
    description: 'Each byte as a \\xNN escape, as in C, Python, PowerShell and shell string literals. Same as hex(style=xesc).',
    story: 'Here the strings appear as \\xNN byte escapes inside a string literal.',
    params: [caseParam],
    examples: [{ input: 'Hi', output: '\\x48\\x69' }, { input: 'kern', params: { case: 'upper' }, output: '\\x6B\\x65\\x72\\x6E' }],
    apply: (input, p) => [{ bytes: hexText(input, 'xesc', isUpper(p)) }],
    decode: hexDecode,
  }),
  enc({
    id: 'decimal',
    label: 'decimal text',
    description: 'Byte values as decimal numbers. sep: space (72 105), comma (72,105), commaspace (72, 105).',
    story: 'Here the strings appear as lists of decimal byte values.',
    params: [{ name: 'sep', type: 'enum', description: 'Separator', values: ['space', 'comma', 'commaspace'], default: 'space' }],
    examples: [
      { input: 'Hi!', output: '72 105 33' },
      { input: 'Hi!', params: { sep: 'commaspace' }, output: '72, 105, 33' },
    ],
    apply: (input, p) => {
      const sep = { space: ' ', comma: ',', commaspace: ', ' }[str(p, 'sep') ?? 'space']!;
      return [{ bytes: latin1(Array.from(input, String).join(sep)) }];
    },
    decode: (output) => numbers(text(output), /(\d+)/g),
  }),
  enc({
    id: 'octal',
    label: 'octal text',
    description: 'Byte values as 3-digit octal. style: escaped (\\110\\151, C/bash/Perl literals) or space (110 151).',
    story: 'Here the strings appear as octal byte escapes.',
    params: [{ name: 'style', type: 'enum', description: 'escaped or space', values: ['escaped', 'space'], default: 'escaped' }],
    examples: [
      { input: 'Hi', output: '\\110\\151' },
      { input: 'Hi', params: { style: 'space' }, output: '110 151' },
    ],
    apply: (input, p) => {
      const o = Array.from(input, (b) => b.toString(8).padStart(3, '0'));
      return [{ bytes: latin1(str(p, 'style') === 'space' ? o.join(' ') : o.map((d) => `\\${d}`).join('')) }];
    },
    decode: (output) => numbers(text(output), /([0-7]{3})/g, 8),
  }),
  enc({
    id: 'fromcharcode',
    label: 'JS String.fromCharCode',
    description: 'JavaScript `String.fromCharCode(72,105,…` without the closing parenthesis, so it also matches inside a longer call.',
    story: 'Here the strings are rebuilt at runtime with JavaScript String.fromCharCode().',
    params: [sepParam],
    examples: [
      { input: 'Hi', output: 'String.fromCharCode(72,105' },
      { input: 'Hi', params: { sep: 'commaspace' }, output: 'String.fromCharCode(72, 105' },
    ],
    apply: (input, p) => [{ bytes: latin1(`String.fromCharCode(${Array.from(input, String).join(str(p, 'sep') === 'commaspace' ? ', ' : ',')}`) }],
    decode: (output) => numbers(text(output).replace(/^String\.fromCharCode\(/, ''), /(\d+)/g),
  }),
  enc({
    id: 'vbachr',
    label: 'VBA Chr() & concatenation',
    description: 'VBA/VBScript `Chr(72) & Chr(105)`. fn picks Chr, ChrW or ChrB. Add nocase: VBA is case-insensitive.',
    story: 'Here the strings are rebuilt at runtime from VBA Chr() calls joined with &.',
    params: [{ name: 'fn', type: 'enum', description: 'Function name', values: ['Chr', 'ChrW', 'ChrB'], default: 'Chr' }, { ...spacesParam, default: true }],
    examples: [
      { input: 'Hi', output: 'Chr(72) & Chr(105)' },
      { input: 'Hi', params: { fn: 'ChrW', spaces: false }, output: 'ChrW(72)&ChrW(105)' },
    ],
    apply: (input, p) => {
      const fn = str(p, 'fn') ?? 'Chr';
      return [{ bytes: latin1(Array.from(input, (b) => `${fn}(${b})`).join(p['spaces'] === false ? '&' : ' & ')) }];
    },
    decode: (output) => numbers(text(output), /\((\d+)\)/g),
  }),
  enc({
    id: 'pschar',
    label: 'PowerShell [char] concatenation',
    description: 'PowerShell `[char]72+[char]105`. Add nocase: PowerShell type names are case-insensitive.',
    story: 'Here the strings are rebuilt at runtime from PowerShell [char] casts joined with +.',
    params: [spacesParam],
    examples: [
      { input: 'Hi', output: '[char]72+[char]105' },
      { input: 'Hi', params: { spaces: true }, output: '[char]72 + [char]105' },
    ],
    apply: (input, p) => [{ bytes: latin1(Array.from(input, (b) => `[char]${b}`).join(p['spaces'] === true ? ' + ' : '+')) }],
    decode: (output) => numbers(text(output), /\[char\](\d+)/gi),
  }),
  enc({
    id: 'bytearray',
    label: 'C/C#/Go byte array',
    description: 'The element list of a byte-array literal (C, C#, Go, Java, Python): `0x48, 0x69` or `72, 105`. The braces are left out so it also matches inside a longer array.',
    story: 'Here the strings are embedded as byte-array literals in source code.',
    params: [
      { name: 'radix', type: 'enum', description: 'hex (0x48) or dec (72)', values: ['hex', 'dec'], default: 'hex' },
      { ...sepParam, default: 'commaspace' },
      caseParam,
    ],
    examples: [
      { input: 'Hi', output: '0x48, 0x69' },
      { input: 'Hi', params: { radix: 'dec', sep: 'comma' }, output: '72,105' },
    ],
    apply: (input, p) => {
      const sep = str(p, 'sep') === 'comma' ? ',' : ', ';
      return [{ bytes: latin1(Array.from(input, (b) => (str(p, 'radix') === 'dec' ? String(b) : `0x${hx(b, isUpper(p))}`)).join(sep)) }];
    },
    decode: (output) => {
      const s = text(output);
      return /0x/i.test(s) ? numbers(s, /0x([0-9a-f]{2})/gi, 16) : numbers(s, /(\d+)/g);
    },
  }),
  enc({
    id: 'url',
    label: 'URL percent-encoding',
    description: 'Percent-encoding. mode all encodes every byte (%48%69); reserved keeps RFC 3986 unreserved characters (A–Z a–z 0–9 - . _ ~) as-is.',
    story: 'Here the strings appear URL percent-encoded.',
    params: [{ name: 'mode', type: 'enum', description: 'all or reserved', values: ['all', 'reserved'], default: 'all' }, { ...caseParam, default: 'upper' }],
    examples: [
      { input: 'a b/', output: '%61%20%62%2F' },
      { input: 'a b/', params: { mode: 'reserved', case: 'lower' }, output: 'a%20b%2f' },
    ],
    apply: (input, p) => {
      const keep = (b: number) => str(p, 'mode') === 'reserved' && /[A-Za-z0-9\-._~]/.test(String.fromCharCode(b));
      return [{ bytes: latin1(Array.from(input, (b) => (keep(b) ? String.fromCharCode(b) : `%${hx(b, isUpper(p))}`)).join('')) }];
    },
    decode: (output) => latin1(text(output).replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))),
  }),
  enc({
    id: 'percentu',
    label: '%uXXXX escapes',
    description:
      'JavaScript escape()/unescape() %uXXXX form. unit byte: one %u00NN per byte. unit pair: two bytes per %u, little-endian, as in heap-spray shellcode (%u6948); an odd last byte is %NN.',
    story: 'Here the strings appear as %uXXXX escapes, as in JavaScript unescape() payloads.',
    params: [{ name: 'unit', type: 'enum', description: 'byte or pair', values: ['byte', 'pair'], default: 'byte' }, { ...caseParam, default: 'upper' }],
    examples: [
      { input: 'Hi', output: '%u0048%u0069' },
      { input: 'Hi!', params: { unit: 'pair' }, output: '%u6948%21' },
    ],
    apply: (input, p) => {
      const up = isUpper(p);
      if (str(p, 'unit') !== 'pair') return [{ bytes: latin1(Array.from(input, (b) => `%u${hx(b, up, 4)}`).join('')) }];
      let s = '';
      for (let i = 0; i < input.length; i += 2) s += i + 1 < input.length ? `%u${hx(input[i]! | (input[i + 1]! << 8), up, 4)}` : `%${hx(input[i]!, up)}`;
      return [{ bytes: latin1(s) }];
    },
    decode: (output, p) => {
      const out: number[] = [];
      for (const m of text(output).matchAll(/%u([0-9a-f]{4})|%([0-9a-f]{2})/gi)) {
        if (m[2]) out.push(parseInt(m[2], 16));
        else {
          const v = parseInt(m[1]!, 16);
          if (str(p, 'unit') === 'pair') out.push(v & 0xff, v >> 8);
          else out.push(v & 0xff);
        }
      }
      return Uint8Array.from(out);
    },
  }),
  enc({
    id: 'htmlent',
    label: 'HTML numeric entities',
    description: 'HTML/XML numeric character references: dec (&#72;&#105;) or hex (&#x48;&#x69;). Add nocase for &#X.',
    story: 'Here the strings appear as HTML numeric character entities.',
    params: [{ name: 'radix', type: 'enum', description: 'dec or hex', values: ['dec', 'hex'], default: 'dec' }, caseParam],
    examples: [
      { input: 'Hi', output: '&#72;&#105;' },
      { input: 'Hi', params: { radix: 'hex' }, output: '&#x48;&#x69;' },
    ],
    apply: (input, p) => [{ bytes: latin1(Array.from(input, (b) => (str(p, 'radix') === 'hex' ? `&#x${hx(b, isUpper(p))};` : `&#${b};`)).join('')) }],
    decode: (output) => Uint8Array.from([...text(output).matchAll(/&#(x?)([0-9a-f]+);/gi)].map((m) => parseInt(m[2]!, m[1] ? 16 : 10))),
  }),
  enc({
    id: 'uesc',
    label: '\\uXXXX escapes',
    description: 'Each byte as a \\u00NN escape (JavaScript, JSON, Java, C#, Python string literals).',
    story: 'Here the strings appear as \\uXXXX escapes inside a string literal.',
    params: [caseParam],
    examples: [
      { input: 'Hi', output: '\\u0048\\u0069' },
      { input: '\xff', params: { case: 'upper' }, output: '\\u00FF' },
    ],
    apply: (input, p) => [{ bytes: latin1(Array.from(input, (b) => `\\u${hx(b, isUpper(p), 4)}`).join('')) }],
    decode: (output) => numbers(text(output), /\\u([0-9a-f]{4})/gi, 16),
  }),
  bitBase('base64x', 'explicit base64 (3 offsets)', 6, 3, 4, STD_B64, {
    description:
      'Base64 written out as text: one pattern per alignment, trimmed to the characters the value fully determines. The portable, inspectable form of the native base64 modifier (prefer the modifier in rules).',
    story: 'Here the strings appear base64-encoded at any alignment.',
    params: [modeParam(3), { name: 'alphabet', type: 'string', description: 'Custom 64-character alphabet (default: standard)' }],
    examples: [
      { input: 'VirtualAlloc', output: 'VmlydHVhbEFsbG9j' },
      { input: 'Hi', params: { mode: 'whole' }, output: 'SGk=' },
    ],
    apply: (input, p) => {
      const alphabet = str(p, 'alphabet') ?? STD_B64;
      if (alphabet.length !== 64 || new Set(alphabet).size !== 64) throw new Error('alphabet must be 64 distinct characters');
      return str(p, 'mode') === 'whole' ? [{ bytes: bitWhole(input, 6, 4, alphabet) }] : bitOffsets(input, 6, 3, alphabet);
    },
    decode: (output, p, variant) => {
      const alphabet = str(p, 'alphabet') ?? STD_B64;
      if (str(p, 'mode') === 'whole') return bitDecode(output, 6, alphabet, 0);
      const o = offsetOf(variant);
      return bitDecode(output, 6, alphabet, firstChar(o, 6) * 6 - 8 * o);
    },
  }),
  bitBase('base32', 'base32 (RFC 4648)', 5, 5, 8, B32, {
    description: 'RFC 4648 base32. offsets: one pattern per alignment (5), trimmed to the characters the value fully determines. whole: the padded encoding of the value alone.',
    story: 'Here the strings appear base32-encoded.',
    examples: [
      { input: 'VirtualAlloc', output: 'KZUXE5DVMFWEC3DMN5R' },
      { input: 'Hi', params: { mode: 'whole' }, output: 'JBUQ====' },
    ],
  }),
  enc({
    id: 'ascii85',
    label: 'ascii85 / base85',
    description: 'Adobe/btoa ascii85 (`!`–`u`, `z` for a zero group), without <~ ~> delimiters. offsets: one pattern per alignment (4), whole 4-byte groups only. whole: the value alone, short last group included.',
    story: 'Here the strings appear ascii85 (base85) encoded.',
    params: [modeParam(4)],
    caseSensitive: true,
    partialDecode: true,
    examples: [
      { input: 'VirtualAlloc', output: '<bZSrF^])PCi"$"' },
      { input: 'Hi', params: { mode: 'whole' }, output: '88/' },
      { input: '\x00\x00\x00\x00ab', params: { mode: 'whole' }, output: 'z@:B' },
    ],
    apply: (input, p) => {
      if (str(p, 'mode') === 'whole') return [{ bytes: latin1(a85Whole(input)) }];
      const out: Variant[] = [];
      for (let o = 0; o < 4; o++) {
        const start = (4 - o) % 4;
        const n = Math.floor((input.length - start) / 4) * 4;
        if (n > 0) out.push({ bytes: latin1(a85Whole(input.subarray(start, start + n))), variant: `o${o}` });
      }
      return out;
    },
    decode: a85Decode,
  }),
  enc({
    id: 'base58',
    label: 'base58 (Bitcoin alphabet)',
    description: 'Base58 with the Bitcoin alphabet. It is a big-number encoding, not positional, so it only matches when the value is the whole encoded blob.',
    story: 'Here the strings appear base58-encoded.',
    params: [],
    caseSensitive: true,
    examples: [
      { input: 'Hi', output: '6Wc' },
      { input: 'hello world', output: 'StV1DL6CwTryKyV' },
      { input: '\x00\x00Hi', output: '116Wc' },
    ],
    apply: (input) => [{ bytes: latin1(b58(input)) }],
    decode: b58Decode,
  }),
];
