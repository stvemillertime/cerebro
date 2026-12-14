import type { BytesTransform } from './types.ts';
import { str } from './params.ts';

const STAIRWELL = 'https://stairwell.com/resources/hunting-with-weak-signals/';

/** Reverse bytes within each `size`-byte chunk. A short tail is kept as-is or reversed. */
export function chunkSwap(input: Uint8Array, size: number, tail: 'keep' | 'reverse' = 'keep'): Uint8Array {
  const out = new Uint8Array(input);
  for (let i = 0; i < input.length; i += size) {
    const end = Math.min(i + size, input.length);
    if (end - i < size && tail === 'keep') break;
    out.set(input.slice(i, end).reverse(), i);
  }
  return out;
}

const tailParam = {
  name: 'tail',
  type: 'enum',
  description: 'What to do with a short last chunk',
  values: ['keep', 'reverse'],
  default: 'keep',
} as const;

const swap = (size: 4 | 8): BytesTransform => ({
  id: `swap${size}`,
  kind: 'bytes',
  tier: 1,
  family: 'rearrange',
  label: `${size}-byte chunk swap`,
  story: `Here the strings appear with the bytes of every ${size === 4 ? 'dword' : 'qword'} reversed, as when text is copied through ${size}-byte integers of the wrong endianness.`,
  description: `Reverse the bytes in each ${size}-byte chunk (${size === 4 ? 'dword' : 'qword'} endianness swap).`,
  refs: [STAIRWELL],
  params: [tailParam],
  examples:
    size === 4
      ? [
          { input: 'kernel32.dll', output: 'nrek23lelld.' },
          { input: 'abcdef', output: 'dcbaef' },
          { input: 'abcdef', params: { tail: 'reverse' }, output: 'dcbafe' },
        ]
      : [{ input: 'VirtualAlloc', output: 'AlautriVlloc' }],
  apply: (input, p) => [{ bytes: chunkSwap(input, size, (str(p, 'tail') ?? 'keep') as 'keep' | 'reverse') }],
  decode: (output, p) => chunkSwap(output, size, (str(p, 'tail') ?? 'keep') as 'keep' | 'reverse'),
});

export const rearrangeTransforms: BytesTransform[] = [
  {
    id: 'reverse',
    kind: 'bytes',
    tier: 1,
    family: 'rearrange',
    label: 'reverse',
    story: 'Here the strings appear reversed, a cheap way to keep them out of plain string listings.',
    description: 'Reverse the byte order of the whole string.',
    refs: [STAIRWELL],
    params: [],
    examples: [{ input: 'kernel32.dll', output: 'lld.23lenrek' }],
    apply: (input) => [{ bytes: input.slice().reverse() }],
    decode: (output) => output.slice().reverse(),
  },
  {
    id: 'flipflop',
    kind: 'bytes',
    tier: 1,
    family: 'rearrange',
    label: 'flipflop (2-byte swap)',
    story: 'Here the strings appear with every pair of bytes swapped (flipflop).',
    description: 'Swap every pair of bytes, as in APT29 FLIPFLOP. An odd last byte stays in place.',
    refs: [STAIRWELL],
    credits: ['Stairwell'],
    params: [],
    examples: [
      { input: 'kernel32.dll', output: 'eknrle23d.ll' },
      { input: 'VirtualAllocEx', output: 'iVtrauAlllcoxE' },
      { input: 'abc', output: 'bac' },
    ],
    apply: (input) => [{ bytes: chunkSwap(input, 2) }],
    decode: (output) => chunkSwap(output, 2),
  },
  swap(4),
  swap(8),
  {
    id: 'utf16swap',
    kind: 'bytes',
    tier: 1,
    family: 'rearrange',
    label: 'UTF-16 endianness swap',
    story: 'Here the UTF-16 strings appear byte-swapped (big-endian instead of little-endian).',
    description: 'Swap the bytes of each UTF-16 code unit (LE ↔ BE). Use with a utf16le/utf16be input encoding; input length must be even.',
    refs: [],
    params: [],
    examples: [{ input: 'AB', outputHex: '4241' }],
    apply: (input) => {
      if (input.length % 2) throw new Error('utf16swap needs an even number of bytes (use a utf16 input encoding)');
      return [{ bytes: chunkSwap(input, 2) }];
    },
    decode: (output) => chunkSwap(output, 2),
  },
];
