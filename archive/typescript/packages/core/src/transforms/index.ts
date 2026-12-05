import type { Transform } from './types.ts';
import { modifierTransforms } from './modifiers.ts';
import { rearrangeTransforms } from './rearrange.ts';
import { substituteTransforms } from './substitute.ts';
import { arithTransforms } from './arith.ts';
import { caseTransforms } from './case.ts';
import { encodingTransforms } from './encoding.ts';

export * from './types.ts';

export const TRANSFORMS: readonly Transform[] = [...modifierTransforms, ...rearrangeTransforms, ...substituteTransforms, ...arithTransforms, ...caseTransforms, ...encodingTransforms];

const byId = new Map(TRANSFORMS.map((t) => [t.id, t]));
if (byId.size !== TRANSFORMS.length) throw new Error('duplicate transform id in registry');

export function getTransform(id: string): Transform | undefined {
  return byId.get(id);
}

/** JSON-safe description of the registry (for `cerebro transforms --json` and UIs). */
export function describeTransforms() {
  return TRANSFORMS.map(({ id, kind, tier, family, label, description, story, refs, credits, params, minLen, examples }) => ({
    id,
    kind,
    tier,
    family,
    label,
    description,
    ...(story ? { story } : {}),
    refs,
    ...(credits ? { credits } : {}),
    params,
    ...(minLen ? { minLen } : {}),
    examples,
  }));
}
