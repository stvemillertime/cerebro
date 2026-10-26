export type Severity = 'error' | 'warning' | 'info';

export interface Diagnostic {
  severity: Severity;
  /** Cerebro codes look like `compat/blocked`; YARA-X codes are its own (`E019`, `slow_pattern`). */
  code: string;
  message: string;
  origin: 'cerebro' | 'yara-x';
  rule?: string;
  pattern?: string;
  input?: string;
  pipeline?: string;
  line?: number;
  column?: number;
  /** Full YARA-X report text, when origin is yara-x. */
  raw?: string;
}

export function diag(severity: Severity, code: string, message: string, extra: Partial<Diagnostic> = {}): Diagnostic {
  return { severity, code, message, origin: 'cerebro', ...extra };
}

/**
 * Parse a YARA-X report (from the WASM `errors`/`warnings` arrays or `yr check` stdout)
 * into diagnostics. Reports start with `error[E001]: ...` or `warning[slow_pattern]: ...`.
 */
export function parseYaraXReport(text: string): Diagnostic[] {
  const out: Diagnostic[] = [];
  const lines = text.split('\n');
  let cur: { d: Diagnostic; raw: string[] } | undefined;
  const flush = () => {
    if (cur) {
      cur.d.raw = cur.raw.join('\n').trimEnd();
      out.push(cur.d);
    }
    cur = undefined;
  };
  for (const line of lines) {
    const m = /^(error|warning)(?:\[([^\]]+)\])?: (.*)$/.exec(line);
    if (m) {
      flush();
      cur = { d: { severity: m[1] as Severity, code: m[2] ?? m[1]!, message: m[3]!, origin: 'yara-x' }, raw: [line] };
      continue;
    }
    if (/^\[ (PASS|WARN|FAIL|ERROR) \]/.test(line)) {
      flush();
      continue;
    }
    if (!cur) continue;
    cur.raw.push(line);
    const loc = /^\s*-->\s+.*?:(\d+):(\d+)\s*$/.exec(line);
    if (loc && cur.d.line === undefined) {
      cur.d.line = Number(loc[1]);
      cur.d.column = Number(loc[2]);
    }
    // First label line under the caret gives a human-readable detail.
    const label = /^\s*\d*\s*\|\s*[\^\-]+\s+(.+)$/.exec(line);
    if (label && !cur.d.message.includes(' — ')) cur.d.message += ` — ${label[1]}`;
  }
  flush();
  return out;
}
