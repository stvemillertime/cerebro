// Rule descriptions, Stairwell-style: say what an analyst would find in a matching file,
// built from each transform's one-sentence `story`. `rules.description` may use the same
// placeholders: {target} {inputs} {count} {stories}.
import type { ResolvedPipeline } from './pipeline.ts';

export const DEFAULT_DESCRIPTION = 'Looks for {target} containing {inputs} in mutated or encoded form. {stories} Methodology rule: labels a technique, not a verdict.';

/** Placeholder written to `hash` meta when `rules.hashPlaceholder` is set and no hash is given. */
export const HASH_PLACEHOLDER = 'TODO: sha256 of a sample this rule should match';

export const HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;

const MAX_LISTED = 3;

/** `'a'`, `'a' and 'b'`, `'a', 'b', 'c' and 4 more`. */
export function inputList(values: string[]): string {
  const q = values.slice(0, MAX_LISTED).map((v) => `'${v}'`);
  const rest = values.length - q.length;
  if (rest > 0) return `${q.join(', ')} and ${rest} more`;
  return q.length <= 1 ? (q[0] ?? '') : `${q.slice(0, -1).join(', ')} and ${q[q.length - 1]}`;
}

/** Unique transform stories of the pipelines, in pipeline and step order. */
export function stories(pipelines: ResolvedPipeline[]): string[] {
  return [...new Set(pipelines.flatMap((p) => p.steps.flatMap((s) => (s.transform.story ? [s.transform.story] : []))))];
}

export function describeRule(template: string, ctx: { inputs: string[]; pipelines: ResolvedPipeline[]; pe: boolean }): string {
  const values: Record<string, string> = {
    target: ctx.pe ? 'PE files' : 'files',
    inputs: inputList(ctx.inputs),
    count: String(ctx.inputs.length),
    stories: stories(ctx.pipelines).join(' '),
  };
  return template
    .replace(/\{(target|inputs|count|stories)\}/g, (_, k: string) => values[k]!)
    .replace(/\s+/g, ' ')
    .trim();
}
