import type { BytesTransform } from './types.ts';
import { expand, int } from './params.ts';

const rol8 = (b: number, n: number) => ((b << n) | (b >>> (8 - n))) & 0xff;

const keyParam = { name: 'k', type: 'range', description: 'Key 1–255, or a range (a-b) to emit one pattern per key', required: true, min: 1, max: 255 } as const;
const bitsParam = { name: 'n', type: 'range', description: 'Rotate count 1–7, or a range', required: true, min: 1, max: 7 } as const;

const op = (
  id: string,
  label: string,
  description: string,
  story: string,
  param: typeof keyParam | typeof bitsParam,
  f: (b: number, k: number) => number,
  inv: (b: number, k: number) => number,
  example: { input: string; k: number; outputHex: string },
): BytesTransform => ({
  id,
  kind: 'bytes',
  tier: 1,
  family: 'arith',
  label,
  story,
  description: `${description} The xor modifier doesn't cover this, so each key is a separate pattern.`,
  refs: [],
  params: [param],
  caseSensitive: true,
  examples: [{ input: example.input, params: { [param.name]: example.k }, outputHex: example.outputHex }],
  apply: (input, p) => expand(p, param.name).map(({ value, variant }) => ({ bytes: input.map((b) => f(b, value)), ...(variant ? { variant } : {}) })),
  decode: (output, p) => output.map((b) => inv(b, int(p, param.name))),
});

export const arithTransforms: BytesTransform[] = [
  op('add', 'per-byte ADD', 'Add a constant to every byte (mod 256).', 'Here the strings appear with a constant added to every byte.', keyParam, (b, k) => (b + k) & 0xff, (b, k) => (b - k) & 0xff, { input: 'abc', k: 1, outputHex: '626364' }),
  op('sub', 'per-byte SUB', 'Subtract a constant from every byte (mod 256).', 'Here the strings appear with a constant subtracted from every byte.', keyParam, (b, k) => (b - k) & 0xff, (b, k) => (b + k) & 0xff, { input: 'abc', k: 1, outputHex: '606162' }),
  op('rol', 'per-byte ROL', 'Rotate every byte left by n bits.', 'Here the strings appear with every byte bit-rotated left.', bitsParam, rol8, (b, n) => rol8(b, 8 - n), { input: 'A', k: 1, outputHex: '82' }),
  op('ror', 'per-byte ROR', 'Rotate every byte right by n bits.', 'Here the strings appear with every byte bit-rotated right.', bitsParam, (b, n) => rol8(b, 8 - n), rol8, { input: 'A', k: 1, outputHex: 'a0' }),
];
