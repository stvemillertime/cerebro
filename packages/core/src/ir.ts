// Pattern IR: what a transform pipeline produces, before rendering to YARA-X text.

export type Modifier =
  | { kind: 'ascii' }
  | { kind: 'wide' }
  | { kind: 'nocase' }
  | { kind: 'fullword' }
  | { kind: 'private' }
  | { kind: 'xor'; min: number; max: number }
  | { kind: 'base64'; alphabet?: string }
  | { kind: 'base64wide'; alphabet?: string };

export type ModifierKind = Modifier['kind'];

/** Canonical rendering order. */
export const MODIFIER_ORDER: readonly ModifierKind[] = ['ascii', 'wide', 'nocase', 'fullword', 'private', 'xor', 'base64', 'base64wide'];

export type HexToken =
  | { t: 'byte'; v: number }
  /** Nibble wildcard: bits set in `mask` must equal `v` (0xf0 = `4?`, 0x0f = `?4`, 0x00 = `??`). */
  | { t: 'masked'; v: number; mask: number }
  /** `max` undefined = unbounded `[min-]`. */
  | { t: 'jump'; min: number; max?: number }
  | { t: 'alt'; options: HexToken[][] };

export type RegexFlags = { nocase?: boolean; dotall?: boolean };

export type Pattern =
  | { kind: 'text'; value: Uint8Array; mods: Modifier[] }
  | { kind: 'hex'; tokens: HexToken[]; mods: Modifier[] }
  | { kind: 'regex'; source: string; flags: RegexFlags; mods: Modifier[] };

export function hasMod(p: { mods: Modifier[] }, kind: ModifierKind): boolean {
  return p.mods.some((m) => m.kind === kind);
}

export function getMod<K extends ModifierKind>(p: { mods: Modifier[] }, kind: K): Extract<Modifier, { kind: K }> | undefined {
  return p.mods.find((m) => m.kind === kind) as Extract<Modifier, { kind: K }> | undefined;
}

export function sortMods(mods: Modifier[]): Modifier[] {
  return [...mods].sort((a, b) => MODIFIER_ORDER.indexOf(a.kind) - MODIFIER_ORDER.indexOf(b.kind));
}
