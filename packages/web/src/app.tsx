// App shell: state, persistence (share hash, then localStorage), and the engine run loop.
import { CEREBRO_VERSION, SPEC_SCHEMA_ID } from '@cerebro/core';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Engine } from './engine.ts';
import { InputPanel } from './inputs.tsx';
import { OutputPanel, type RunState, download } from './output.tsx';
import { Preview } from './preview.tsx';
import { decodeShare, encodeShare } from './share.ts';
import { DEFAULT_STATE, type UiState, fromSpec, toSpec } from './state.ts';
import { TransformPanel } from './transforms.tsx';

const STORAGE_KEY = 'cerebro.session.v1';
const DEBOUNCE_MS = 350;

function loadStored(): UiState | undefined {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? { ...DEFAULT_STATE, ...(JSON.parse(raw) as Partial<UiState>) } : undefined;
  } catch {
    return undefined;
  }
}

function store(s: UiState) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(s));
  } catch {
    // Private mode or blocked storage: the share URL still carries the state.
  }
}

export function App() {
  const [state, setState] = useState<UiState | undefined>();
  const [run, setRun] = useState<RunState>({ status: 'idle' });
  const [notice, setNotice] = useState<string>();
  const [focus, setFocus] = useState<number>();
  const engine = useMemo(() => new Engine(), []);
  const lastHash = useRef('');

  // Initial state: share hash first, then the last session, then defaults.
  useEffect(() => {
    const load = async () => {
      try {
        const spec = await decodeShare(location.hash);
        if (spec !== undefined) return setState(fromSpec(spec));
      } catch (e) {
        setNotice(`Couldn't read the shared spec: ${(e as Error).message}`);
      }
      setState(loadStored() ?? DEFAULT_STATE);
    };
    load();
    const onHash = () => {
      if (location.hash.slice(1) === lastHash.current) return;
      decodeShare(location.hash)
        .then((spec) => spec !== undefined && setState(fromSpec(spec)))
        .catch((e: Error) => setNotice(`Couldn't read the shared spec: ${e.message}`));
    };
    addEventListener('hashchange', onHash);
    return () => removeEventListener('hashchange', onHash);
  }, []);

  const spec = useMemo(() => (state ? toSpec(state) : undefined), [state]);

  // Persist, update the share hash, and regenerate (debounced).
  useEffect(() => {
    if (!state || !spec) return;
    store(state);
    let stale = false;
    const t = setTimeout(async () => {
      const hash = await encodeShare(spec);
      if (stale) return;
      lastHash.current = hash;
      history.replaceState(null, '', `#${hash}`);
      if (spec.inputs.length === 0 || spec.pipelines.length === 0) {
        setRun({ status: 'idle' });
        return;
      }
      setRun((r) => ({ ...r, status: 'running' }));
      try {
        const res = await engine.generate(spec, state.selfTest);
        if (!stale) setRun({ status: 'done', report: res.report, ms: res.ms });
      } catch (e) {
        if (!stale && (e as Error).message !== 'cancelled') setRun({ status: 'error', error: (e as Error).message });
      }
    }, DEBOUNCE_MS);
    return () => {
      stale = true;
      clearTimeout(t);
    };
  }, [spec, state?.selfTest]);

  if (!state || !spec) return <p class="pad">Loading…</p>;
  const update = (p: Partial<UiState>) => setState((s) => ({ ...(s ?? DEFAULT_STATE), ...p }));

  const share = async () => {
    const url = `${location.href.split('#')[0]}#${await encodeShare(spec)}`;
    try {
      await navigator.clipboard.writeText(url);
      setNotice('Share link copied.');
    } catch {
      setNotice(`Share link: ${url}`);
    }
  };
  const importSpec = async (f: File | undefined) => {
    if (!f) return;
    try {
      setState(fromSpec(JSON.parse(await f.text())));
      setNotice(`Imported ${f.name}.`);
    } catch (e) {
      setNotice(`Couldn't import ${f.name}: ${(e as Error).message}`);
    }
  };

  return (
    <>
      <header>
        <h1>
          Cerebro <span class="muted">{CEREBRO_VERSION}</span>
        </h1>
        <p class="muted grow">String mutations and encodings → YARA-X rules, compiled and self-tested in your browser.</p>
        <button class="small" onClick={share}>
          Copy share link
        </button>
        <button class="small" onClick={() => download('cerebro.spec.json', `${JSON.stringify({ $schema: SPEC_SCHEMA_ID, ...spec }, null, 2)}\n`, 'application/json')}>
          Export spec
        </button>
        <label class="button small">
          Import spec
          <input type="file" accept=".json,application/json" hidden onChange={(e) => importSpec(e.currentTarget.files?.[0])} />
        </label>
      </header>
      {notice && (
        <p class="notice" role="status">
          {notice}{' '}
          <button class="link" onClick={() => setNotice(undefined)}>
            dismiss
          </button>
        </p>
      )}
      <main>
        <InputPanel state={state} update={update} />
        <TransformPanel state={state} update={update} />
        <OutputPanel
          state={state}
          update={update}
          run={run}
          focusLine={focus}
          onCancel={() => {
            engine.cancel();
            setRun({ status: 'idle' });
          }}
          onScan={async (f) => engine.scan(f.name, await f.arrayBuffer())}
        />
      </main>
      {run.report && run.report.patterns.length > 0 && <Preview report={run.report} onFocus={setFocus} />}
      <footer class="muted">
        Methodology rules label files; they are not verdicts. Measure where they hit, then tune. ·{' '}
        <a href="https://github.com/stvemillertime/Cerebro" target="_blank" rel="noopener noreferrer">
          source
        </a>
      </footer>
    </>
  );
}
