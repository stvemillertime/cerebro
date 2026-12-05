// Preview table: input → pipeline → bytes → pattern → noise chip, one row per pattern.
import { useState } from 'preact/hooks';
import type { Report } from './protocol.ts';

const LIMIT = 300;

export function Preview({ report, onFocus }: { report: Report; onFocus: (line: number) => void }) {
  const [filter, setFilter] = useState('');
  const failed = new Set((report.validation?.selfTest?.failed ?? []).map((f) => `${f.rule}\0${f.pattern}`));
  const tested = !!report.validation?.selfTest;
  const q = filter.toLowerCase();
  const rows = report.patterns.filter((p) => !q || `${p.input.value} ${p.pipeline} ${p.id} ${p.noise.quality}`.toLowerCase().includes(q));
  return (
    <section class="panel preview">
      <div class="row">
        <h2 class="grow">Patterns</h2>
        <input class="filter" type="search" placeholder="Filter (value, pipeline, weak…)" value={filter} onInput={(e) => setFilter(e.currentTarget.value)} />
      </div>
      <div class="tablewrap">
        <table>
          <thead>
            <tr>
              <th>Input</th>
              <th>Pipeline</th>
              <th>Bytes</th>
              <th>Pattern</th>
              <th>Noise</th>
              {tested && <th>Test</th>}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, LIMIT).map((p) => {
              const bad = failed.has(`${p.rule}\0${p.id}`);
              return (
                <tr key={`${p.rule}/${p.id}`} onClick={() => p.line && onFocus(p.line)}>
                  <td>
                    {p.input.value}
                    {p.sources.length > 1 && <span class="muted"> +{p.sources.length - 1}</span>}
                  </td>
                  <td>
                    <code>{p.pipeline}</code>
                    {p.variant && <span class="muted"> {p.variant}</span>}
                  </td>
                  <td class="bytes" title={p.bytesHex}>
                    {p.preview ?? <span class="muted">{p.kind}</span>}
                  </td>
                  <td class="pat" title={`${p.id} = ${p.rendered}`}>
                    <code>{p.rendered}</code>
                  </td>
                  <td>
                    <span class={`chip ${p.noise.quality}`} title={[`atom ${p.noise.atom} B, ${p.noise.length} B long, entropy ${p.noise.entropy}`, ...p.noise.reasons].join('\n')}>
                      {p.noise.quality}
                    </span>
                  </td>
                  {tested && <td class={bad ? 'bad' : 'good'}>{bad ? '✗' : '✓'}</td>}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > LIMIT && (
        <p class="muted">
          Showing {LIMIT} of {rows.length.toLocaleString()} patterns. Filter to narrow it down; the rule has them all.
        </p>
      )}
    </section>
  );
}
