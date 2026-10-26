// Identifier sanitize + dedupe. YARA-X identifiers are [A-Za-z0-9_]; rule names must not
// start with a digit or be a keyword. Pattern identifiers ($...) may start with a digit.
import { shortHash } from './bytes.ts';

export const KEYWORDS = new Set(
  (
    'all and any ascii at base64 base64wide condition contains defined endswith entrypoint false filesize for fullword global ' +
    'icontains iendswith iequals import in include int16 int16be int32 int32be int8 int8be istartswith matches meta nocase none ' +
    'not of or private rule startswith strings them true uint16 uint16be uint32 uint32be uint8 uint8be wide with xor'
  ).split(' '),
);

const MAX_FRAGMENT = 48;

/** Collapse anything outside [A-Za-z0-9_] to `_`. Long values are truncated with a hash suffix. */
export function sanitize(s: string, fallback = 'x'): string {
  let out = s.replace(/[^A-Za-z0-9_]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
  if (out === '') out = `${fallback}_${shortHash(s)}`;
  if (out.length > MAX_FRAGMENT) out = `${out.slice(0, MAX_FRAGMENT - 5)}_${shortHash(s)}`;
  return out;
}

export function ruleName(s: string): string {
  let out = s.replace(/[^A-Za-z0-9_]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '') || 'cerebro';
  if (/^[0-9]/.test(out)) out = `r_${out}`;
  if (KEYWORDS.has(out)) out = `${out}_`;
  return out;
}

/** Hands out unique names; a collision gets `_2`, `_3`, … */
export class NameAllocator {
  private used = new Set<string>();

  allocate(base: string): string {
    let name = base;
    for (let n = 2; this.used.has(name.toLowerCase()); n++) name = `${base}_${n}`;
    this.used.add(name.toLowerCase());
    return name;
  }
}
