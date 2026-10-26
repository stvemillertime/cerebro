import type { ParamValue, Params } from './types.ts';

export function int(params: Params, name: string): number {
  const v = params[name];
  if (typeof v !== 'number') throw new Error(`param ${name} must be a number`);
  return v;
}

export function str(params: Params, name: string): string | undefined {
  const v = params[name];
  return typeof v === 'string' ? v : undefined;
}

export function rangeOf(v: ParamValue | undefined): { min: number; max: number } {
  if (typeof v === 'number') return { min: v, max: v };
  if (v && typeof v === 'object') return v;
  throw new Error('expected a number or range');
}

/** All values of a `range` param, with a variant suffix when it is more than one value. */
export function expand(params: Params, name: string, width = 2): { value: number; variant?: string }[] {
  const { min, max } = rangeOf(params[name]);
  const out: { value: number; variant?: string }[] = [];
  for (let k = min; k <= max; k++) out.push(min === max ? { value: k } : { value: k, variant: `${name}${k.toString(16).padStart(width, '0')}` });
  return out;
}
