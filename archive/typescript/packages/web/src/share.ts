// Share URLs: spec v1 JSON in the URL hash, deflate-raw compressed (`#z=…`), or plain
// base64url JSON (`#j=…`) where CompressionStream is missing. No DOM; runs in Node too.

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function pipe(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const out = new Response(new Blob([bytes as Uint8Array<ArrayBuffer>]).stream().pipeThrough(stream));
  return new Uint8Array(await out.arrayBuffer());
}

const canCompress = () => typeof CompressionStream === 'function' && typeof DecompressionStream === 'function';

/** Spec → hash fragment (without the leading `#`). */
export async function encodeShare(spec: unknown): Promise<string> {
  const json = enc.encode(JSON.stringify(spec));
  if (!canCompress()) return `j=${toBase64Url(json)}`;
  return `z=${toBase64Url(await pipe(json, new CompressionStream('deflate-raw')))}`;
}

/** Hash fragment (with or without `#`) → parsed spec JSON, or undefined when there is none. */
export async function decodeShare(hash: string): Promise<unknown> {
  const h = hash.replace(/^#/, '');
  const m = /^([zj])=([A-Za-z0-9_-]+)$/.exec(h);
  if (!m) return undefined;
  const raw = fromBase64Url(m[2]!);
  const json = m[1] === 'z' ? await pipe(raw, new DecompressionStream('deflate-raw')) : raw;
  return JSON.parse(dec.decode(json));
}
