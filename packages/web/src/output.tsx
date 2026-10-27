// Right panel: rule settings, the rendered rule with YARA-X diagnostics, copy/download,
// and the "test a file" drop zone.
import { type Diagnostic, type Grouping, GROUPINGS, QUALITIES, type Quality } from '@cerebro/core';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import type { Report, ScanReport } from './protocol.ts';
import type { UiState } from './state.ts';

export type RunState = { status: 'idle' | 'running' | 'done' | 'error'; report?: Report; ms?: number; error?: string };

export function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Settings({ state, update }: { state: UiState; update: (p: Partial<UiState>) => void }) {
  const r = state.rules;
  const setRules = (p: Partial<UiState['rules']>) => {
    const next = { ...r, ...p };
    for (const k of Object.keys(p) as (keyof typeof p)[]) if (p[k] === '' || p[k] === undefined) delete next[k];
    update({ rules: next });
  };
  return (
    <details class="settings">
      <summary>Rule settings</summary>
      <div class="grid2">
        <label class="field">
          <span>Name prefix</span>
          <input type="text" placeholder="cerebro" value={r.prefix ?? ''} onChange={(e) => setRules({ prefix: e.currentTarget.value.trim() })} />
        </label>
        <label class="field">
          <span>Author</span>
          <input type="text" value={r.author ?? ''} onChange={(e) => setRules({ author: e.currentTarget.value.trim() })} />
        </label>
        <label class="field">
          <span>Grouping</span>
          <select value={r.grouping ?? 'per-pipeline'} onChange={(e) => setRules({ grouping: e.currentTarget.value === 'per-pipeline' ? undefined : (e.currentTarget.value as Grouping) })}>
            {GROUPINGS.map((g) => (
              <option value={g}>{g}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Min quality</span>
          <select value={state.minQuality ?? ''} onChange={(e) => update({ minQuality: (e.currentTarget.value || undefined) as Quality | undefined })}>
            <option value="">keep all</option>
            {QUALITIES.slice(1).map((q) => (
              <option value={q}>{q} or better</option>
            ))}
          </select>
        </label>
      </div>
      <p class="muted">Condition: {r.condition ? <code>{r.condition.template}</code> : <code>any of them</code>} (edit other templates in the spec)</p>
    </details>
  );
}

function sevCounts(d: Diagnostic[]) {
  return { error: d.filter((x) => x.severity === 'error').length, warning: d.filter((x) => x.severity === 'warning').length, info: d.filter((x) => x.severity === 'info').length };
}

function Diagnostics({ diags, onJump }: { diags: Diagnostic[]; onJump: (d: Diagnostic) => void }) {
  const [showInfo, setShowInfo] = useState(false);
  const c = sevCounts(diags);
  const shown = diags.filter((d) => showInfo || d.severity !== 'info').slice(0, 200);
  if (diags.length === 0) return <p class="ok">No diagnostics.</p>;
  return (
    <div class="diags">
      <p class="row">
        <span class="sev error">{c.error} error(s)</span>
        <span class="sev warning">{c.warning} warning(s)</span>
        <button class="link" onClick={() => setShowInfo(!showInfo)}>
          {showInfo ? 'hide' : 'show'} {c.info} info
        </button>
      </p>
      <ul>
        {shown.map((d) => (
          <li class={`sev ${d.severity}`}>
            <button class="link" onClick={() => onJump(d)} title={d.raw ?? d.message}>
              <b>{d.code}</b> {d.rule ? `${d.rule}${d.pattern ? ` ${d.pattern}` : ''}: ` : ''}
              {d.message}
              {d.line ? ` (line ${d.line})` : ''}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ScanZone({ onScan, disabled }: { onScan: (f: File) => Promise<ScanReport>; disabled: boolean }) {
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<ScanReport>();
  const [err, setErr] = useState<string>();
  const run = async (f: File | undefined) => {
    if (!f || disabled) return;
    setBusy(true);
    setErr(undefined);
    try {
      setRes(await onScan(f));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div class="scan">
      <h3>Test a file</h3>
      <label
        class={`drop ${over ? 'over' : ''} ${disabled ? 'disabled' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          run(e.dataTransfer?.files[0]);
        }}
      >
        <input type="file" hidden disabled={disabled} onChange={(e) => run(e.currentTarget.files?.[0])} />
        {busy ? 'Scanning…' : disabled ? 'Generate a rule that compiles first' : 'Drop a file here or click to pick one. It is scanned in your browser and never uploaded.'}
      </label>
      {err && <p class="error">{err}</p>}
      {res && (
        <div class="scanres">
          <p>
            <b>{res.file}</b> ({res.size.toLocaleString()} bytes):{' '}
            {res.fired.length ? (
              <span class="ok">fired {res.fired.join(', ')}</span>
            ) : (
              <span class="muted">no rule fired</span>
            )}
            {res.hits.length > 0 && res.fired.length < new Set(res.hits.map((h) => h.rule)).size && <span class="muted"> (some patterns matched, but their rule's condition or gate did not)</span>}
          </p>
          {res.diagnostics.map((d) => (
            <p class={`sev ${d.severity}`}>{d.message}</p>
          ))}
          {res.hits.length === 0 ? (
            <p class="muted">No pattern matched.</p>
          ) : (
            <ul class="hits">
              {res.hits.map((h) => (
                <li>
                  <code>{h.pattern}</code> <span class="muted">{h.rule}</span> · {h.count}
                  {h.count >= 50 ? '+' : ''} match(es)
                  {h.matches.map((m) => (
                    <div class="hexline">
                      <span class="off">0x{m.offset.toString(16).padStart(8, '0')}</span> <span class="ctx">{m.before}</span>
                      <mark>{m.hit}</mark>
                      <span class="ctx">{m.after}</span>
                    </div>
                  ))}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

export function OutputPanel({
  state,
  update,
  run,
  onCancel,
  onScan,
  focusLine,
}: {
  state: UiState;
  update: (p: Partial<UiState>) => void;
  run: RunState;
  onCancel: () => void;
  onScan: (f: File) => Promise<ScanReport>;
  focusLine?: number;
}) {
  const rep = run.report;
  const source = rep?.yar ?? '';
  const [copied, setCopied] = useState(false);
  const [jump, setJump] = useState<number>();
  const pre = useRef<HTMLDivElement>(null);
  const diagLines = useMemo(() => {
    const m = new Map<number, Diagnostic['severity']>();
    for (const d of rep?.diagnostics ?? []) if (d.line && d.origin === 'yara-x' && m.get(d.line) !== 'error') m.set(d.line, d.severity);
    return m;
  }, [rep]);
  const target = jump ?? focusLine;
  useEffect(() => {
    if (target) pre.current?.querySelector(`[data-line="${target}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }, [target]);

  const onJump = (d: Diagnostic) => {
    const line = d.line ?? rep?.patterns.find((p) => p.rule === d.rule && p.id === d.pattern)?.line;
    if (line) setJump(line);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(source);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    } catch {
      setCopied(false);
    }
  };
  const st = rep?.validation?.selfTest;
  const compiled = rep?.validation?.compiled;

  return (
    <section class="panel output">
      <h2>Rule</h2>
      <Settings state={state} update={update} />
      <label class="toggle">
        <input type="checkbox" checked={state.pe} onChange={(e) => update({ pe: e.currentTarget.checked })} />
        PE files only <code class="muted">uint16(0) == 0x5a4d and …</code>
      </label>
      <label class="toggle">
        <input type="checkbox" checked={state.selfTest} onChange={(e) => update({ selfTest: e.currentTarget.checked })} />
        Self-test (plant every pattern in synthetic buffers and scan)
      </label>

      <div class="status row">
        {run.status === 'running' && (
          <>
            <span class="badge">Generating…</span>
            <button class="small ghost" onClick={onCancel}>
              Cancel
            </button>
          </>
        )}
        {run.status === 'error' && <span class="badge bad">{run.error}</span>}
        {rep && run.status !== 'running' && (
          <>
            <span class={`badge ${compiled ? 'good' : compiled === false ? 'bad' : ''}`}>{compiled ? 'compiles in YARA-X 1.21' : compiled === false ? 'does not compile' : 'not compiled'}</span>
            {st && (
              <span class={`badge ${st.failed.length ? 'bad' : 'good'}`}>
                self-test {st.passed}/{st.samples}
              </span>
            )}
            <span class="muted">
              {rep.rules.length} rule(s), {rep.patterns.length} pattern(s){run.ms !== undefined ? `, ${run.ms} ms` : ''}
            </span>
          </>
        )}
      </div>

      <div class="row">
        <button class="small" disabled={!source} onClick={copy}>
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button class="small" disabled={!source} onClick={() => download(`${rep?.rules[0]?.name ?? 'cerebro'}.yar`, source, 'text/plain')}>
          Download .yar
        </button>
      </div>

      <div class="code" ref={pre}>
        {source ? (
          source.split('\n').map((l, i) => (
            <div class={`line ${diagLines.get(i + 1) ?? ''} ${target === i + 1 ? 'focus' : ''}`} data-line={i + 1}>
              <span class="ln">{i + 1}</span>
              <span class="src">{l || ' '}</span>
            </div>
          ))
        ) : (
          <p class="muted pad">{run.status === 'running' ? 'Working…' : 'Add an input and a transform to generate a rule.'}</p>
        )}
      </div>

      {rep && <Diagnostics diags={rep.diagnostics} onJump={onJump} />}
      <ScanZone onScan={onScan} disabled={!source || compiled === false || run.status === 'running'} />
    </section>
  );
}
