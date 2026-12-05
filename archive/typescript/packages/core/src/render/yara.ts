// IR → YARA-X rule text. YARA-X only: no dialect switches.
import type { HexToken, Modifier, Pattern } from '../ir.ts';
import { sortMods } from '../ir.ts';

const hex2 = (b: number) => b.toString(16).padStart(2, '0');

/** Escape bytes for a YARA-X text string literal. */
export function escapeText(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) {
    if (b === 0x22) s += '\\"';
    else if (b === 0x5c) s += '\\\\';
    else if (b === 0x09) s += '\\t';
    else if (b === 0x0a) s += '\\n';
    else if (b === 0x0d) s += '\\r';
    else if (b >= 0x20 && b < 0x7f) s += String.fromCharCode(b);
    else s += `\\x${hex2(b)}`;
  }
  return s;
}

export function escapeString(s: string): string {
  return s.replace(/[\\"]/g, (c) => `\\${c}`).replace(/[^\x20-\x7e]/g, (c) => {
    const code = c.charCodeAt(0);
    return code === 0x0a ? '\\n' : code === 0x09 ? '\\t' : code < 0x100 ? `\\x${hex2(code)}` : '?';
  });
}

export function renderModifier(m: Modifier): string {
  switch (m.kind) {
    case 'xor':
      if (m.min === 0 && m.max === 255) return 'xor';
      return m.min === m.max ? `xor(${m.min})` : `xor(${m.min}-${m.max})`;
    case 'base64':
    case 'base64wide':
      return m.alphabet === undefined ? m.kind : `${m.kind}("${escapeString(m.alphabet)}")`;
    default:
      return m.kind;
  }
}

export class HexRenderError extends Error {}

/** Merge consecutive jumps (YARA-X warns `consecutive_jumps`); reject leading/trailing jumps. */
export function normalizeHex(tokens: HexToken[]): HexToken[] {
  const out: HexToken[] = [];
  for (const t of tokens) {
    const prev = out[out.length - 1];
    if (t.t === 'jump' && prev?.t === 'jump') {
      out[out.length - 1] = { t: 'jump', min: prev.min + t.min, ...(prev.max !== undefined && t.max !== undefined ? { max: prev.max + t.max } : {}) };
    } else if (t.t === 'alt') {
      out.push({ t: 'alt', options: t.options.map((o) => normalizeHex(o)) });
    } else out.push(t);
  }
  if (out[0]?.t === 'jump' || out[out.length - 1]?.t === 'jump') throw new HexRenderError('hex pattern must not start or end with a jump');
  return out;
}

function renderHexTokens(tokens: HexToken[]): string {
  return tokens
    .map((t) => {
      switch (t.t) {
        case 'byte':
          return hex2(t.v);
        case 'masked': {
          const hi = t.mask & 0xf0 ? (t.v >> 4).toString(16) : '?';
          const lo = t.mask & 0x0f ? (t.v & 0xf).toString(16) : '?';
          return hi + lo;
        }
        case 'jump':
          return t.max === undefined ? `[${t.min}-]` : t.min === t.max ? `[${t.min}]` : `[${t.min}-${t.max}]`;
        case 'alt':
          return `(${t.options.map((o) => renderHexTokens(o)).join(' | ')})`;
      }
    })
    .join(' ');
}

export function renderPattern(p: Pattern): string {
  const mods = sortMods(p.mods).map(renderModifier);
  let body: string;
  if (p.kind === 'text') body = `"${escapeText(p.value)}"`;
  else if (p.kind === 'hex') body = `{ ${renderHexTokens(normalizeHex(p.tokens))} }`;
  else body = `/${p.source}/${p.flags.nocase ? 'i' : ''}${p.flags.dotall ? 's' : ''}`;
  return [body, ...mods].join(' ');
}

export type MetaValue = string | number | boolean;

export interface RenderString {
  id: string;
  pattern: Pattern;
  comment?: string;
}

export interface RenderRule {
  name: string;
  tags?: string[];
  isPrivate?: boolean;
  meta: [string, MetaValue][];
  strings: RenderString[];
  condition: string;
}

export interface RenderedRuleset {
  text: string;
  /** 1-based line → what is on it, for mapping YARA-X diagnostics back. */
  lines: Map<number, { rule: string; pattern?: string }>;
}

const renderMeta = (v: MetaValue) => (typeof v === 'string' ? `"${escapeString(v)}"` : String(v));

/** Comments are single-line and printable; anything else is escaped. */
const commentText = (s: string) => s.replace(/[^\x20-\x7e]/g, (c) => `\\x${hex2(c.charCodeAt(0) & 0xff)}`);

export function renderRuleset(rules: RenderRule[], opts: { header?: string[]; conditionOverride?: string } = {}): RenderedRuleset {
  const out: string[] = [];
  const lines = new Map<number, { rule: string; pattern?: string }>();
  for (const h of opts.header ?? []) out.push(`// ${commentText(h)}`);
  if (opts.header?.length) out.push('');
  for (const r of rules) {
    const at = (pattern?: string) => lines.set(out.length + 1, pattern ? { rule: r.name, pattern } : { rule: r.name });
    at();
    out.push(`${r.isPrivate ? 'private ' : ''}rule ${r.name}${r.tags?.length ? ` : ${r.tags.join(' ')}` : ''} {`);
    if (r.meta.length) {
      at();
      out.push('  meta:');
      for (const [k, v] of r.meta) {
        at();
        out.push(`    ${k} = ${renderMeta(v)}`);
      }
    }
    at();
    out.push('  strings:');
    for (const s of r.strings) {
      at(s.id);
      out.push(`    ${s.id} = ${renderPattern(s.pattern)}${s.comment ? ` // ${commentText(s.comment)}` : ''}`);
    }
    at();
    out.push('  condition:');
    at();
    out.push(`    ${opts.conditionOverride ?? r.condition}`);
    at();
    out.push('}');
    out.push('');
  }
  return { text: out.join('\n'), lines };
}
