// UI state ⇄ spec v1. The spec is the contract: share URLs and "export spec" carry it,
// and anything in an imported spec that the UI doesn't edit is kept so it round-trips.
import {
  type InputEncoding,
  type InputSpec,
  type OptionsSpec,
  type PipelineSpec,
  type Quality,
  type RulesSpec,
  type SpecV1,
  getTransform,
  parsePipeline,
  validateSpec,
} from '@cerebro/core';

export interface UiState {
  /** One value per line; blank lines and `#` comments are skipped. */
  text: string;
  /** Selected lists/ buckets. */
  lists: string[];
  encoding: InputEncoding;
  /** Pipelines in spec order, as text (`flipflop`, `xor(key=1-16)`, `wide | base64`). */
  pipelines: string[];
  pe: boolean;
  minQuality?: Quality;
  selfTest: boolean;
  /** Spec parts the UI doesn't edit, kept from an imported spec. */
  extraInputs: InputSpec[];
  extraPipelines: PipelineSpec[];
  rules: RulesSpec;
  options: OptionsSpec;
}

export const DEFAULT_STATE: UiState = {
  text: 'VirtualAlloc\nkernel32.dll',
  lists: [],
  encoding: 'ascii',
  pipelines: ['flipflop', 'reverse', 'fallchill', 'rot13', 'wide | base64'],
  pe: false,
  selfTest: true,
  extraInputs: [],
  extraPipelines: [],
  rules: {},
  options: {},
};

export function inputLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
}

/** `id` or `id(args)` naming one registered transform, else undefined. */
export function singleStep(pipeline: string): { id: string; args: string } | undefined {
  try {
    if (parsePipeline(pipeline).length !== 1) return undefined;
  } catch {
    return undefined;
  }
  const m = /^\s*([A-Za-z][A-Za-z0-9_-]*)\s*(?:\((.*)\))?\s*$/s.exec(pipeline);
  if (!m || !getTransform(m[1]!.toLowerCase())) return undefined;
  return { id: m[1]!.toLowerCase(), args: (m[2] ?? '').trim() };
}

export const stepText = (id: string, args: string) => (args.trim() ? `${id}(${args.trim()})` : id);

/** Starter arguments for transforms whose params are required, so a checked box compiles. */
export const PARAM_HINTS: Record<string, string> = { caesar: 'n=3', add: 'k=1-8', sub: 'k=1-8', rol: 'n=1-7', ror: 'n=1-7' };

export function toSpec(s: UiState): SpecV1 {
  // Buckets first, then typed values: the order the example and golden specs use.
  const inputs: InputSpec[] = [...s.lists.map((list) => ({ list })), ...inputLines(s.text), ...s.extraInputs];
  const pipelines: PipelineSpec[] = [...s.pipelines.map((p) => p.trim()).filter(Boolean), ...s.extraPipelines];
  const { pe: _pe, ...otherGates } = s.rules.gates ?? {};
  const gates = { ...otherGates, ...(s.pe ? { pe: true } : {}) };
  const { gates: _g, ...otherRules } = s.rules;
  const rules: RulesSpec = { ...otherRules, ...(Object.keys(gates).length ? { gates } : {}) };
  const { minQuality: _q, ...otherOptions } = s.options;
  const options: OptionsSpec = { ...otherOptions, ...(s.minQuality ? { minQuality: s.minQuality } : {}) };
  return {
    version: 1,
    ...(s.encoding !== 'ascii' ? { encoding: s.encoding } : {}),
    inputs,
    pipelines,
    ...(Object.keys(rules).length ? { rules } : {}),
    ...(Object.keys(options).length ? { options } : {}),
  };
}

/** Spec → UI state. Throws with the spec diagnostics when the spec is structurally invalid. */
export function fromSpec(input: unknown): UiState {
  const { spec, diagnostics } = validateSpec(input);
  if (!spec) throw new Error(diagnostics.map((d) => d.message).join('; '));
  const lines: string[] = [];
  const lists: string[] = [];
  const extraInputs: InputSpec[] = [];
  for (const i of spec.inputs) {
    if (typeof i === 'string' && !i.includes('\n') && i.trim() === i && !i.startsWith('#')) lines.push(i);
    else if (typeof i === 'object' && 'list' in i && i.encoding === undefined) lists.push(i.list);
    else extraInputs.push(i);
  }
  const pipelines: string[] = [];
  const extraPipelines: PipelineSpec[] = [];
  for (const p of spec.pipelines) (typeof p === 'string' ? pipelines : extraPipelines).push(p);
  const { pe, ...gates } = spec.rules?.gates ?? {};
  const { gates: _g, ...rules } = spec.rules ?? {};
  const { minQuality, ...options } = spec.options ?? {};
  return {
    text: lines.join('\n'),
    lists,
    encoding: spec.encoding ?? 'ascii',
    pipelines,
    pe: !!pe,
    ...(minQuality ? { minQuality } : {}),
    selfTest: true,
    extraInputs,
    extraPipelines,
    rules: { ...rules, ...(Object.keys(gates).length ? { gates } : {}) },
    options,
  };
}

/** Toggle a single-transform pipeline on or off, keeping the order of the rest. */
export function toggleTransform(pipelines: string[], id: string, on: boolean): string[] {
  const rest = pipelines.filter((p) => singleStep(p)?.id !== id);
  return on ? [...rest, stepText(id, PARAM_HINTS[id] ?? '')] : rest;
}

export function setArgs(pipelines: string[], id: string, args: string): string[] {
  return pipelines.map((p) => (singleStep(p)?.id === id ? stepText(id, args) : p));
}
