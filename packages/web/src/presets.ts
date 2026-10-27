// Transform presets. Each one replaces the pipeline list; inputs and rule settings stay.
// Stack strings (Tier 3) and API hashes (Phase 4) get presets once those transforms exist.
import { TRANSFORMS } from '@cerebro/core';

export interface Preset {
  id: string;
  label: string;
  description: string;
  pipelines: string[];
}

/** Modifiers that only make sense next to something else, and transforms that need UTF-16 input. */
const NOT_ALONE = new Set(['private', 'fullword', 'utf16swap']);

export const PRESETS: Preset[] = [
  {
    id: 'stairwell',
    label: 'Stairwell classic',
    description: 'The original Cerebro mutations from "Hunting with weak signals": byte swaps, reversal, FALLCHILL, ROT13, and PowerShell-style wide base64.',
    pipelines: ['flipflop', 'reverse', 'fallchill', 'rot13', 'wide | base64'],
  },
  {
    id: 'script',
    label: 'PowerShell / script',
    description: 'Forms that show up in scripts and macros: -EncodedCommand base64, char-code concatenation, escapes and percent-encoding.',
    pipelines: ['wide | base64', 'base64', 'pschar', 'vbachr', 'fromcharcode', 'xesc', 'uesc', 'hex', 'decimal', 'url', 'percentu', 'htmlent'],
  },
  {
    id: 'obfuscation',
    label: 'Simple obfuscation',
    description: 'Cheap native forms first: wide, single-byte XOR and base64, plus their UTF-16 combinations.',
    pipelines: ['wide', 'xor', 'wide | xor', 'base64', 'base64wide', 'wide | base64'],
  },
  {
    id: 'kitchen',
    label: 'Kitchen sink',
    description: 'Every transform that runs with its default parameters. Noisy by design: use the noise chips and min quality to prune.',
    pipelines: TRANSFORMS.filter((t) => !NOT_ALONE.has(t.id) && !t.params.some((p) => p.required)).map((t) => t.id),
  },
];
