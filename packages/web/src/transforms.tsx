// Middle panel: presets, the transform checklist grouped by tier, and chained pipelines.
import { describeTransforms } from '@cerebro/core';
import { useState } from 'preact/hooks';
import { PRESETS } from './presets.ts';
import { type UiState, setArgs, singleStep, toggleTransform } from './state.ts';

type Described = ReturnType<typeof describeTransforms>[number];

const TRANSFORMS = describeTransforms();

const TIERS: Record<number, string> = {
  0: 'Tier 0 · native YARA-X modifiers',
  1: 'Tier 1 · rearrange and substitute',
  2: 'Tier 2 · text encodings',
  3: 'Tier 3 · code patterns',
  4: 'Tier 4 · API hashing',
  5: 'Tier 5 · custom',
};

const tiers = [...new Set(TRANSFORMS.map((t) => t.tier))].sort();

function paramHelp(t: Described): string {
  return t.params
    .map((p) => `${p.name}${p.required ? '' : '?'}: ${p.type}${p.values ? ` (${p.values.join('|')})` : ''}${p.default !== undefined ? ` = ${typeof p.default === 'object' ? `${p.default.min}-${p.default.max}` : p.default}` : ''} — ${p.description}`)
    .join('\n');
}

function Info({ t }: { t: Described }) {
  return (
    <div class="info">
      <p>{t.description}</p>
      {t.story && <p class="muted">In a rule: “{t.story}”</p>}
      {t.params.length > 0 && <pre class="params">{paramHelp(t)}</pre>}
      {t.examples.length > 0 && (
        <p class="examples">
          {t.examples.slice(0, 2).map((e) => (
            <code>
              {e.input} → {e.output ?? e.outputHex}
            </code>
          ))}
        </p>
      )}
      {t.refs.length > 0 && (
        <ul class="refs">
          {t.refs.map((r) => (
            <li>
              <a href={r} target="_blank" rel="noopener noreferrer">
                {r.replace(/^https?:\/\/(www\.)?/, '')}
              </a>
            </li>
          ))}
        </ul>
      )}
      {t.credits && <p class="muted">Credit: {t.credits.join(', ')}</p>}
    </div>
  );
}

function TransformRow({ t, state, update }: { t: Described; state: UiState; update: (p: Partial<UiState>) => void }) {
  const [open, setOpen] = useState(false);
  const current = state.pipelines.map(singleStep).find((s) => s?.id === t.id);
  return (
    <li class={current ? 'on' : ''}>
      <div class="trow">
        <label class="grow" title={t.description}>
          <input type="checkbox" checked={!!current} onChange={(e) => update({ pipelines: toggleTransform(state.pipelines, t.id, e.currentTarget.checked) })} />
          <span>{t.label}</span>
          <code class="muted">{t.id}</code>
        </label>
        {current && t.params.length > 0 && (
          <input
            class="args"
            type="text"
            spellcheck={false}
            placeholder={t.params.map((p) => p.name).join(', ')}
            value={current.args}
            title={paramHelp(t)}
            onChange={(e) => update({ pipelines: setArgs(state.pipelines, t.id, e.currentTarget.value) })}
          />
        )}
        <button class={`icon ${open ? 'active' : ''}`} aria-label={`About ${t.label}`} aria-expanded={open} onClick={() => setOpen(!open)}>
          i
        </button>
      </div>
      {open && <Info t={t} />}
    </li>
  );
}

export function TransformPanel({ state, update }: { state: UiState; update: (p: Partial<UiState>) => void }) {
  const [chain, setChain] = useState('');
  const chains = state.pipelines.filter((p) => !singleStep(p));
  const addChain = () => {
    const c = chain.trim();
    if (c && !state.pipelines.includes(c)) update({ pipelines: [...state.pipelines, c] });
    setChain('');
  };

  return (
    <section class="panel transforms">
      <h2>Transforms</h2>
      <div class="presets">
        {PRESETS.map((p) => (
          <button class="small" title={p.description} onClick={() => update({ pipelines: p.pipelines })}>
            {p.label}
          </button>
        ))}
        <button class="small ghost" onClick={() => update({ pipelines: [] })}>
          Clear
        </button>
      </div>

      <h3>Chains</h3>
      <p class="muted">Pipelines of several steps, run left to right. Native modifiers go last.</p>
      <ul class="chains">
        {chains.map((c) => (
          <li>
            <code>{c}</code>
            <button class="icon" aria-label={`Remove ${c}`} onClick={() => update({ pipelines: state.pipelines.filter((p) => p !== c) })}>
              ×
            </button>
          </li>
        ))}
        {state.extraPipelines.length > 0 && <li class="muted">+ {state.extraPipelines.length} structured pipeline(s) from the imported spec</li>}
      </ul>
      <form
        class="row"
        onSubmit={(e) => {
          e.preventDefault();
          addChain();
        }}
      >
        <input class="grow" type="text" spellcheck={false} placeholder="utf16le | reverse | base64" value={chain} onInput={(e) => setChain(e.currentTarget.value)} />
        <button class="small" type="submit">
          Add
        </button>
      </form>

      {tiers.map((tier) => (
        <div class="tier">
          <h3>{TIERS[tier] ?? `Tier ${tier}`}</h3>
          <ul class="tlist">
            {TRANSFORMS.filter((t) => t.tier === tier).map((t) => (
              <TransformRow key={t.id} t={t} state={state} update={update} />
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}
