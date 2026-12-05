// Condition templates → YARA-X condition text. YARA-X pattern-set wildcards are
// trailing-only and families aren't identifier prefixes, so a subset of a rule's
// patterns is written as an explicit list; the whole rule is `them`. YARA-X rejects
// unused patterns (E022) except `$_…` ones, so a template that uses only some patterns
// reports the rest as `unused` and the caller renames them.
import { type Diagnostic, diag } from './diagnostics.ts';
import type { ConditionSpec, GatesSpec } from './spec.ts';
import { FAMILIES, type Family, type PatternRole } from './transforms/types.ts';

export interface ConditionPattern {
  id: string;
  family: Family;
  role?: PatternRole;
}

const DEFAULT_ADJACENT_DISTANCE = 8;

/** `them` when the subset is the whole rule, else `($a, $b, …)`. */
function set(sub: ConditionPattern[], all: ConditionPattern[]): string {
  return sub.length === all.length ? 'them' : `(${sub.map((p) => p.id).join(', ')})`;
}

/** `n of …`, warning when n exceeds the set (YARA-X also flags it as `invariant_expr`). */
function nOf(n: number, sub: ConditionPattern[], all: ConditionPattern[], what: string, warn: (msg: string) => void): string {
  if (n > sub.length) warn(`${n} of ${what}, but there are only ${sub.length} pattern(s); it can never match`);
  return `${n} of ${set(sub, all)}`;
}

/** Families present in the rule, in registry order. */
const familiesOf = (patterns: ConditionPattern[]) => FAMILIES.filter((f) => patterns.some((p) => p.family === f));

export function gateText(g: GatesSpec | undefined): string[] {
  const out: string[] = [];
  if (g?.pe) out.push('uint16(0) == 0x5a4d');
  if (g?.filesize !== undefined) out.push(`filesize < ${g.filesize}`);
  return out;
}

export interface ConditionResult {
  text: string;
  /** Pattern ids the condition doesn't reference; render them as `$_…` so YARA-X accepts them. */
  unused: string[];
}

/** `$abc` → `$_abc`: YARA-X allows `$_` patterns to go unused, and still reports their matches. */
export const unusedId = (id: string) => (id.startsWith('$_') ? id : `$_${id.slice(1)}`);

/**
 * Condition for one rule. Returns undefined (with an error diagnostic) when the
 * template can't be satisfied by this rule's patterns at all, e.g. a family it lacks.
 */
export function conditionText(c: ConditionSpec | undefined, gates: GatesSpec | undefined, patterns: ConditionPattern[], rule: string, diags: Diagnostic[]): ConditionResult | undefined {
  const warn = (msg: string) => diags.push(diag('warning', 'rule/condition', msg, { rule }));
  const fail = (msg: string) => {
    diags.push(diag('error', 'rule/condition', `${msg}; rule skipped`, { rule }));
    return undefined;
  };
  const ofFamily = (family: Family | undefined) => (family ? patterns.filter((p) => p.family === family) : patterns);

  let body: string;
  let used: ConditionPattern[] = patterns;
  switch (c?.template ?? 'any') {
    case 'all':
      body = 'all of them';
      break;
    case 'n_of': {
      const { n, family } = c as Extract<ConditionSpec, { template: 'n_of' }>;
      const sub = ofFamily(family);
      if (sub.length === 0) return fail(`no ${family} patterns in this rule`);
      used = sub;
      body = nOf(n, sub, patterns, family ? `the ${family} patterns` : 'them', warn);
      break;
    }
    case 'count': {
      const { n, family } = c as Extract<ConditionSpec, { template: 'count' }>;
      const sub = ofFamily(family);
      if (sub.length === 0) return fail(`no ${family} patterns in this rule`);
      used = sub;
      body = `(${sub.map((p) => `#${p.id.slice(1)}`).join(' + ')}) > ${n}`;
      break;
    }
    case 'each_family': {
      const n = (c as Extract<ConditionSpec, { template: 'each_family' }>).n ?? 1;
      const parts = familiesOf(patterns).map((f) => nOf(n, ofFamily(f), patterns, `the ${f} patterns`, warn));
      body = parts.length === 1 ? parts[0]! : parts.map((p) => `(${p})`).join(' and ');
      break;
    }
    case 'adjacent': {
      const distance = (c as Extract<ConditionSpec, { template: 'adjacent' }>).distance ?? DEFAULT_ADJACENT_DISTANCE;
      const anchors = patterns.filter((p) => p.role === 'anchor');
      const followers = patterns.filter((p) => p.role === 'follow');
      if (anchors.length === 0 || followers.length === 0) return fail('adjacent needs anchor and follower patterns (from a code-pattern transform such as bobstack)');
      used = [...anchors, ...followers];
      body = `for any of ${set(anchors, patterns)} : ( any of ${set(followers, patterns)} at @ + ${distance} )`;
      break;
    }
    case 'raw':
      body = (c as Extract<ConditionSpec, { template: 'raw' }>).expr;
      break;
    default:
      body = 'any of them';
  }
  const g = gateText(gates);
  const unused = patterns.filter((p) => !used.includes(p)).map((p) => p.id);
  if (unused.length) diags.push(diag('info', 'rule/unused-pattern', `${unused.length} pattern(s) outside the condition are kept as $_ context patterns`, { rule }));
  return { text: g.length ? [...g, `(${body})`].join(' and ') : body, unused };
}
