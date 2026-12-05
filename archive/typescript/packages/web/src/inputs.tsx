// Left panel: values, lists/ buckets, input encoding.
import { INPUT_ENCODINGS, type InputEncoding } from '@cerebro/core';
import { useEffect, useMemo, useState } from 'preact/hooks';
import { type UiState, inputLines } from './state.ts';

export interface ListEntry {
  name: string;
  file: string;
  description: string;
  count: number;
}

const BIG = 2000;

export function InputPanel({ state, update }: { state: UiState; update: (p: Partial<UiState>) => void }) {
  const [manifest, setManifest] = useState<ListEntry[] | undefined>();
  const [manifestError, setManifestError] = useState<string>();
  const [filter, setFilter] = useState('');

  useEffect(() => {
    fetch(new URL('lists/manifest.json', document.baseURI))
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((m: { lists: ListEntry[] }) => setManifest(m.lists))
      .catch((e: Error) => setManifestError(e.message));
  }, []);

  const lines = inputLines(state.text).length;
  const listCount = useMemo(() => state.lists.reduce((n, l) => n + (manifest?.find((m) => m.name === l)?.count ?? 0), 0), [state.lists, manifest]);
  const total = lines + listCount + state.extraInputs.length;
  const shown = (manifest ?? []).filter((m) => !filter || `${m.name} ${m.description}`.toLowerCase().includes(filter.toLowerCase()));

  const toggleList = (name: string, on: boolean) => update({ lists: on ? [...state.lists, name] : state.lists.filter((l) => l !== name) });

  const loadFile = async (f: File | undefined) => {
    if (!f) return;
    const text = await f.text();
    update({ text: [state.text.trimEnd(), text.trim()].filter(Boolean).join('\n') });
  };

  return (
    <section class="panel inputs">
      <h2>Inputs</h2>
      <label class="field">
        <span>Values, one per line</span>
        <textarea rows={8} spellcheck={false} value={state.text} onInput={(e) => update({ text: e.currentTarget.value })} placeholder="VirtualAlloc" />
      </label>
      <div class="row">
        <label class="button small">
          Load .txt
          <input type="file" accept=".txt,text/plain" hidden onChange={(e) => loadFile(e.currentTarget.files?.[0])} />
        </label>
        <label class="field inline">
          <span>Encoding</span>
          <select value={state.encoding} onChange={(e) => update({ encoding: e.currentTarget.value as InputEncoding })}>
            {INPUT_ENCODINGS.map((e) => (
              <option value={e}>{e}</option>
            ))}
          </select>
        </label>
      </div>

      <h3>
        Lists <span class="muted">({state.lists.length} selected)</span>
      </h3>
      {manifestError && <p class="error">Couldn't load lists/manifest.json: {manifestError}</p>}
      {manifest && (
        <>
          <input class="filter" type="search" placeholder="Filter lists" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
          <ul class="lists">
            {shown.map((m) => (
              <li key={m.name}>
                <label title={m.file}>
                  <input type="checkbox" checked={state.lists.includes(m.name)} onChange={(e) => toggleList(m.name, e.currentTarget.checked)} />
                  <span class="grow">{m.description}</span>
                  <span class={`count ${m.count > BIG ? 'big' : ''}`}>{m.count.toLocaleString()}</span>
                </label>
              </li>
            ))}
          </ul>
        </>
      )}
      {state.extraInputs.length > 0 && (
        <p class="muted">
          + {state.extraInputs.length} input(s) from the imported spec (hex, named or per-input encoding).{' '}
          <button class="link" onClick={() => update({ extraInputs: [] })}>
            drop
          </button>
        </p>
      )}
      <p class={`total ${total > BIG ? 'warn' : ''}`}>
        {total.toLocaleString()} input value(s){total > BIG ? ' — a big run; generation and self-test can take a while' : ''}
      </p>
    </section>
  );
}
