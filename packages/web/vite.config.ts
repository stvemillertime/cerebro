// Static build for GitHub Pages: relative base, core consumed from source, lists/ copied in.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { type Plugin, defineConfig, defaultClientConditions } from 'vite';

const LISTS = fileURLToPath(new URL('../../lists/', import.meta.url));
const listFiles = () => readdirSync(LISTS).filter((f) => f.endsWith('.txt') || f === 'manifest.json');

/** Serve ../../lists at lists/ in dev, and emit it into dist/lists/ on build. */
function lists(): Plugin {
  return {
    name: 'cerebro-lists',
    configureServer(server) {
      server.middlewares.use('/lists/', (req, res, next) => {
        const f = decodeURIComponent((req.url ?? '').split('?')[0]!.replace(/^\//, ''));
        if (!listFiles().includes(f)) return next();
        res.setHeader('content-type', f.endsWith('.json') ? 'application/json' : 'text/plain; charset=utf-8');
        res.end(readFileSync(join(LISTS, f)));
      });
    },
    generateBundle() {
      for (const f of listFiles()) this.emitFile({ type: 'asset', fileName: `lists/${f}`, source: readFileSync(join(LISTS, f)) });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [lists()],
  resolve: { conditions: ['source', ...defaultClientConditions] },
  oxc: { jsx: { runtime: 'automatic', importSource: 'preact' } },
  worker: { format: 'es' },
  build: { target: 'es2022', chunkSizeWarningLimit: 8000 },
});
