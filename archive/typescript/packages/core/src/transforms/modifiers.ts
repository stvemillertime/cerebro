import type { ModifierTransform } from './types.ts';
import { rangeOf, str } from './params.ts';

const YARA_DOCS = 'https://virustotal.github.io/yara-x/docs/writing_rules/text-patterns/';

const simple = (id: 'ascii' | 'wide' | 'nocase' | 'fullword' | 'private', label: string, description: string, story?: string): ModifierTransform => ({
  id,
  kind: 'modifier',
  tier: 0,
  family: 'modifier',
  label,
  description,
  ...(story ? { story } : {}),
  refs: [YARA_DOCS],
  params: [],
  examples: [],
  modifier: () => ({ kind: id }),
});

const alphabetParam = {
  name: 'alphabet',
  type: 'string',
  description: 'Custom 64-character base64 alphabet (default: standard)',
} as const;

export const modifierTransforms: ModifierTransform[] = [
  simple('ascii', 'ascii', 'Match the single-byte form. Add it next to `wide` to match both.'),
  simple('wide', 'wide (UTF-16LE)', 'Match the string interleaved with zero bytes (UTF-16LE for ASCII). Before base64 it means "widen then encode" (PowerShell -EncodedCommand); after base64 it becomes base64wide.', 'Here the strings appear as UTF-16LE (wide) text.'),
  simple('nocase', 'nocase', 'Case-insensitive match. Cheaper than enumerating case variants. Not compatible with xor or base64.'),
  simple('fullword', 'fullword', 'Only match when delimited by non-alphanumeric bytes. With xor, YARA-X checks the delimiters after XOR-decoding.'),
  simple('private', 'private', 'Pattern is not reported in matches; use for building blocks.'),
  {
    id: 'xor',
    kind: 'modifier',
    tier: 0,
    family: 'modifier',
    label: 'xor (single-byte key)',
    story: 'Here the strings appear XOR-encoded with a single-byte key.',
    description: 'Match the string XORed with every single-byte key in the range. Native; no expansion.',
    refs: [YARA_DOCS],
    params: [{ name: 'key', type: 'range', description: 'Key or key range, e.g. 5 or 1-255', default: { min: 1, max: 255 }, min: 0, max: 255 }],
    examples: [],
    modifier: (p) => ({ kind: 'xor', ...rangeOf(p['key']) }),
  },
  {
    id: 'base64',
    kind: 'modifier',
    tier: 0,
    family: 'modifier',
    label: 'base64',
    story: 'Here the strings appear base64-encoded.',
    description: 'Match the base64 encoding at all three alignments. Input must be at least 3 bytes.',
    refs: [YARA_DOCS],
    params: [alphabetParam],
    minLen: 3,
    examples: [],
    modifier: (p) => {
      const alphabet = str(p, 'alphabet');
      return alphabet === undefined ? { kind: 'base64' } : { kind: 'base64', alphabet };
    },
  },
  {
    id: 'base64wide',
    kind: 'modifier',
    tier: 0,
    family: 'modifier',
    label: 'base64wide',
    story: 'Here the strings appear base64-encoded and then widened to UTF-16LE.',
    description: 'Match the base64 encoding, then widened (UTF-16LE base64 text). Same as `base64 | wide`.',
    refs: [YARA_DOCS],
    params: [alphabetParam],
    minLen: 3,
    examples: [],
    modifier: (p) => {
      const alphabet = str(p, 'alphabet');
      return alphabet === undefined ? { kind: 'base64wide' } : { kind: 'base64wide', alphabet };
    },
  },
];
