// Byte helpers. Everything in Cerebro works on Uint8Array, never on JS strings,
// so input encoding is an explicit first stage.

export type InputEncoding = 'ascii' | 'utf8' | 'utf16le' | 'utf16be' | 'latin1' | 'hex';

export const INPUT_ENCODINGS: readonly InputEncoding[] = ['ascii', 'utf8', 'utf16le', 'utf16be', 'latin1', 'hex'];

export class EncodingError extends Error {}

export function encodeInput(value: string, encoding: InputEncoding): Uint8Array {
  switch (encoding) {
    case 'ascii': {
      const out = new Uint8Array(value.length);
      for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i);
        if (c > 0x7f) throw new EncodingError(`non-ASCII character at index ${i}; use encoding "utf8" or "latin1"`);
        out[i] = c;
      }
      return out;
    }
    case 'latin1': {
      const out = new Uint8Array(value.length);
      for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i);
        if (c > 0xff) throw new EncodingError(`character at index ${i} is outside Latin-1`);
        out[i] = c;
      }
      return out;
    }
    case 'utf8':
      return utf8(value);
    case 'utf16le':
    case 'utf16be': {
      const out = new Uint8Array(value.length * 2);
      for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i);
        const [a, b] = encoding === 'utf16le' ? [c & 0xff, c >> 8] : [c >> 8, c & 0xff];
        out[2 * i] = a;
        out[2 * i + 1] = b;
      }
      return out;
    }
    case 'hex':
      return fromHex(value);
  }
}

function utf8(value: string): Uint8Array {
  const out: number[] = [];
  for (const ch of value) {
    const c = ch.codePointAt(0)!;
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/i, '').replace(/[\s:,]|\\x|0x/gi, '');
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new EncodingError(`invalid hex string: ${JSON.stringify(hex)}`);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function toHex(bytes: Uint8Array, sep = ''): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(sep);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function latin1(s: string): Uint8Array {
  return encodeInput(s, 'latin1');
}

/** Printable preview: ASCII as-is, everything else as \xNN. */
export function preview(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b >= 0x20 && b < 0x7f && b !== 0x5c ? String.fromCharCode(b) : b === 0x5c ? '\\\\' : `\\x${b.toString(16).padStart(2, '0')}`;
  return s;
}

export function widen(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length * 2);
  bytes.forEach((b, i) => (out[2 * i] = b));
  return out;
}

export const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard (or custom-alphabet) base64 with '=' padding. Runtime-agnostic: no btoa/Buffer. */
export function base64(bytes: Uint8Array, alphabet = STD_B64): Uint8Array {
  let s = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const [a = 0, b = 0, c = 0] = [bytes[i], bytes[i + 1], bytes[i + 2]];
    const n = (a << 16) | (b << 8) | c;
    const left = bytes.length - i;
    s += alphabet[(n >> 18) & 63]! + alphabet[(n >> 12) & 63]!;
    s += left > 1 ? alphabet[(n >> 6) & 63]! : '=';
    s += left > 2 ? alphabet[n & 63]! : '=';
  }
  return latin1(s);
}

/** Deterministic PRNG (mulberry32) so planted samples are reproducible. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function isAlpha(b: number): boolean {
  return (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
}

export function isAlnum(b: number): boolean {
  return isAlpha(b) || (b >= 0x30 && b <= 0x39);
}

/** Short stable hash (FNV-1a 32) for identifier fragments of long/odd params. */
export function shortHash(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
  return h.toString(16).padStart(8, '0').slice(0, 4);
}
