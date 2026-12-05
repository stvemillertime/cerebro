// Resolve `{list: ref}` inputs: a path (relative to the spec), or a bucket name in lists/.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** packages/cli/{src,dist}/ → repo root. */
export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

export function listResolver(baseDir: string, listsDirs: string[] = []) {
  const dirs = [...listsDirs, join(baseDir, 'lists'), join(REPO_ROOT, 'lists')];
  return (ref: string): string[] => {
    const candidates = isAbsolute(ref)
      ? [ref]
      : [resolve(baseDir, ref), ...dirs.flatMap((d) => [join(d, ref), join(d, `${ref}.txt`)])];
    const hit = candidates.find((c) => existsSync(c));
    if (!hit) throw new Error(`not found (looked in ${candidates.join(', ')})`);
    return readFileSync(hit, 'utf8').split(/\r?\n/);
  };
}
