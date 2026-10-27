import type { Modifier, Pattern } from '../ir.ts';

export type Tier = 0 | 1 | 2 | 3 | 4 | 5;

export const FAMILIES = ['modifier', 'rearrange', 'substitute', 'arith', 'case', 'encoding', 'code', 'hash', 'custom'] as const;

export type Family = (typeof FAMILIES)[number];

export type ParamValue = number | string | boolean | { min: number; max: number };

export interface ParamSpec {
  name: string;
  /** `range` accepts `n` or `a-b`; a range makes the transform emit one variant per value. */
  type: 'int' | 'range' | 'string' | 'enum' | 'bool';
  description: string;
  required?: boolean;
  default?: ParamValue;
  min?: number;
  max?: number;
  values?: readonly string[];
}

export type Params = Record<string, ParamValue>;

export interface Example {
  input: string;
  params?: Params;
  /** Expected output, latin1 text (use `outputHex` for non-printable output). */
  output?: string;
  outputHex?: string;
}

interface TransformBase {
  id: string;
  tier: Tier;
  family: Family;
  label: string;
  description: string;
  refs: string[];
  credits?: string[];
  /** One Stairwell-style sentence for rule descriptions: what an analyst would see in a file. */
  story?: string;
  params: ParamSpec[];
  /** Minimum input length in bytes. */
  minLen?: number;
  examples: Example[];
}

export interface Variant {
  bytes: Uint8Array;
  /** Appended to the pattern identifier, e.g. `k05`. */
  variant?: string;
}

/** Bytes → bytes. Composable; may return several variants. */
export interface BytesTransform extends TransformBase {
  kind: 'bytes';
  /** Output is case-sensitive by construction (opcodes, keys): `nocase` is rejected. */
  caseSensitive?: boolean;
  apply(input: Uint8Array, params: Params): Variant[];
  /** Inverse for round-trip tests, for a single (non-range) parameter set. */
  decode?(output: Uint8Array, params: Params, variant?: string): Uint8Array;
  /**
   * `decode` recovers only the part of the input this output fully determines (offset
   * variants of base64/base32/ascii85 trim the characters that depend on unknown neighbours).
   */
  partialDecode?: boolean;
}

/** A native YARA-X modifier: emitted, not expanded. Always runs after byte transforms. */
export interface ModifierTransform extends TransformBase {
  kind: 'modifier';
  modifier(params: Params): Modifier;
}

export interface EmittedPattern {
  pattern: Pattern;
  variant?: string;
  /** Buffers that must match, for planted-sample tests when the generic planter can't derive them (hex/regex). */
  samples?: Uint8Array[];
  /** Part this pattern plays in a multi-pattern condition (bobstack: dword anchor, byte/word follower). */
  role?: PatternRole;
}

export type PatternRole = 'anchor' | 'follow';

/** Bytes → final patterns (hex/regex code-pattern families). Terminal: only modifiers may follow. */
export interface EmitterTransform extends TransformBase {
  kind: 'emitter';
  emit(input: Uint8Array, params: Params): EmittedPattern[];
}

export type Transform = BytesTransform | ModifierTransform | EmitterTransform;
