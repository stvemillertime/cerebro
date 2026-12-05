import type { BytesTransform } from './types.ts';
import { isAlpha } from '../bytes.ts';

const lower = (b: number) => (b >= 0x41 && b <= 0x5a ? b + 0x20 : b);
const upper = (b: number) => (b >= 0x61 && b <= 0x7a ? b - 0x20 : b);

const caseT = (id: string, label: string, description: string, story: string, examples: BytesTransform['examples'], apply: BytesTransform['apply']): BytesTransform => ({
  id,
  kind: 'bytes',
  tier: 1,
  family: 'case',
  label,
  story,
  description: `${description} Prefer the nocase modifier when it is compatible (not with xor/base64).`,
  refs: [],
  params: [],
  examples,
  apply,
});

export const caseTransforms: BytesTransform[] = [
  caseT('lower', 'lowercase', 'Lowercase ASCII letters.', 'Here the strings appear in lowercase.', [{ input: 'VirtualAlloc', output: 'virtualalloc' }], (i) => [{ bytes: i.map(lower) }]),
  caseT('upper', 'UPPERCASE', 'Uppercase ASCII letters.', 'Here the strings appear in uppercase.', [{ input: 'VirtualAlloc', output: 'VIRTUALALLOC' }], (i) => [{ bytes: i.map(upper) }]),
  caseT('title', 'Title Case', 'Uppercase the first letter of each word, lowercase the rest.', 'Here the strings appear in Title Case.', [{ input: 'virtual ALLOC-ex', output: 'Virtual Alloc-Ex' }], (i) => [
    { bytes: i.map((b, j) => (j === 0 || !isAlpha(i[j - 1]!) ? upper(b) : lower(b))) },
  ]),
  caseT('alternate', 'aLtErNaTe case', 'Alternate case on each letter. Emits both phases (aBcD and AbCd).', 'Here the strings appear in aLtErNaTiNg case.', [{ input: 'VirtualAlloc', output: 'vIrTuAlAlLoC' }], (i) => {
    const phase = (start: 0 | 1) => {
      let n = start;
      return i.map((b) => (isAlpha(b) ? (n++ % 2 ? upper(b) : lower(b)) : b));
    };
    return [
      { bytes: phase(0), variant: 'lo' },
      { bytes: phase(1), variant: 'up' },
    ];
  }),
];
