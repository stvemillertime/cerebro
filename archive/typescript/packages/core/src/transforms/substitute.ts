import type { BytesTransform } from './types.ts';
import { int } from './params.ts';

const map = (input: Uint8Array, f: (b: number) => number) => input.map(f);

const isUpper = (b: number) => b >= 0x41 && b <= 0x5a;
const isLower = (b: number) => b >= 0x61 && b <= 0x7a;

const shiftLetters = (b: number, n: number) =>
  isUpper(b) ? 0x41 + ((((b - 0x41 + n) % 26) + 26) % 26) : isLower(b) ? 0x61 + ((((b - 0x61 + n) % 26) + 26) % 26) : b;

/** FALLCHILL: lowercase a–z (inclusive) map to 0xdb - c, so a↔z, b↔y. Self-inverse. */
export const fallchill = (b: number) => (isLower(b) ? 0xdb - b : b);

const rot47 = (b: number) => (b >= 33 && b <= 126 ? 33 + ((b - 33 + 47) % 94) : b);

const atbash = (b: number) => (isUpper(b) ? 0x41 + 0x5a - b : isLower(b) ? 0x61 + 0x7a - b : b);

export const substituteTransforms: BytesTransform[] = [
  {
    id: 'fallchill',
    kind: 'bytes',
    tier: 1,
    family: 'substitute',
    label: 'FALLCHILL',
    story: 'Here the strings appear under the FALLCHILL letter substitution (each lowercase letter mirrored, a to z).',
    description: 'Lazarus FALLCHILL string encoding: lowercase a–z become 0xdb - c (a↔z). Other bytes are unchanged.',
    refs: ['https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations', 'https://twitter.com/stvemillertime/status/1485990404948381698'],
    params: [],
    examples: [
      { input: 'abcz.dll', output: 'zyxa.woo' },
      { input: 'kernel32.dll', output: 'pvimvo32.woo' },
    ],
    apply: (input) => [{ bytes: map(input, fallchill) }],
    decode: (output) => map(output, fallchill),
  },
  {
    id: 'rot13',
    kind: 'bytes',
    tier: 1,
    family: 'substitute',
    label: 'ROT13',
    story: 'Here the strings appear ROT13-rotated.',
    description: 'Rotate ASCII letters by 13.',
    refs: [],
    params: [],
    examples: [{ input: 'kernel32.dll', output: 'xreary32.qyy' }],
    apply: (input) => [{ bytes: map(input, (b) => shiftLetters(b, 13)) }],
    decode: (output) => map(output, (b) => shiftLetters(b, 13)),
  },
  {
    id: 'rot47',
    kind: 'bytes',
    tier: 1,
    family: 'substitute',
    label: 'ROT47',
    story: 'Here the strings appear ROT47-rotated.',
    description: 'Rotate printable ASCII (0x21–0x7e) by 47.',
    refs: [],
    params: [],
    examples: [{ input: 'VirtualAlloc', output: "':CEF2=p==@4" }],
    apply: (input) => [{ bytes: map(input, rot47) }],
    decode: (output) => map(output, rot47),
  },
  {
    id: 'atbash',
    kind: 'bytes',
    tier: 1,
    family: 'substitute',
    label: 'Atbash',
    story: 'Here the strings appear Atbash-substituted (alphabet mirrored).',
    description: 'Mirror the alphabet (A↔Z, a↔z), preserving case.',
    refs: [],
    params: [],
    examples: [{ input: 'VirtualAlloc', output: 'ErigfzoZoolx' }],
    apply: (input) => [{ bytes: map(input, atbash) }],
    decode: (output) => map(output, atbash),
  },
  {
    id: 'caesar',
    kind: 'bytes',
    tier: 1,
    family: 'substitute',
    label: 'Caesar shift',
    story: 'Here the strings appear with their letters Caesar-shifted.',
    description: 'Shift ASCII letters by n, preserving case.',
    refs: [],
    params: [{ name: 'n', type: 'int', description: 'Shift 1–25', required: true, min: 1, max: 25 }],
    examples: [{ input: 'VirtualAlloc', params: { n: 3 }, output: 'YluwxdoDoorf' }],
    apply: (input, p) => [{ bytes: map(input, (b) => shiftLetters(b, int(p, 'n'))) }],
    decode: (output, p) => map(output, (b) => shiftLetters(b, -int(p, 'n'))),
  },
];
