// Generate lists/manifest.json (name, description, count) for the web list picker.
//   node scripts/lists-manifest.ts [--check]
// --check exits 1 when the committed manifest is stale.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = fileURLToPath(new URL('../lists/', import.meta.url));
const out = join(dir, 'manifest.json');

const WORDS: Record<string, string> = { api: 'API', apis: 'APIs', dll: 'DLL', dllnames: 'DLL names', dns: 'DNS', ntapi: 'NT API', rpc: 'RPC', winhttp: 'WinHTTP', wininet: 'WinINet', webdav: 'WebDAV', ws2: 'WS2', wnet: 'WNet', iphelper: 'IP Helper', p2p: 'P2P', groupingapi: 'Grouping API', webservicesapi: 'Web Services API', winfilteringplatform: 'Filtering Platform', undoc: 'undocumented', win10: 'Win10', all: 'all', z: '' };

function describe(name: string): string {
  const words = name.split('_').map((w) => WORDS[w] ?? w).filter(Boolean);
  const text = words.join(' ').replace(/\bwindows\b/, 'Windows');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const lists = readdirSync(dir)
  .filter((f) => f.endsWith('.txt'))
  .sort()
  .map((file) => {
    const name = file.slice(0, -4);
    const count = readFileSync(join(dir, file), 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim() && !l.trim().startsWith('#')).length;
    return { name, file, description: describe(name), count };
  });

const text = `${JSON.stringify({ version: 1, lists }, null, 2)}\n`;
if (process.argv.includes('--check')) {
  let current = '';
  try {
    current = readFileSync(out, 'utf8');
  } catch {}
  if (current !== text) {
    console.error('lists/manifest.json is stale; run `npm run lists:manifest`');
    process.exit(1);
  }
  console.log(`lists/manifest.json is up to date (${lists.length} lists)`);
} else {
  writeFileSync(out, text);
  console.log(`wrote lists/manifest.json (${lists.length} lists)`);
}
