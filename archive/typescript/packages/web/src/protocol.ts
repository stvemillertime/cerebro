// Messages between the page and the engine worker. Everything here is structured-clone safe.
import type { Diagnostic, SpecV1, patternJson, report } from '@cerebro/core';

export type Report = ReturnType<typeof report>;
export type PatternRow = ReturnType<typeof patternJson>;

export interface PatternHit {
  rule: string;
  pattern: string;
  /** Total matches YARA-X reported (capped by the scanner). */
  count: number;
  matches: { offset: number; length: number; /** Hex of the bytes around the match. */ before: string; hit: string; after: string }[];
}

export interface ScanReport {
  file: string;
  size: number;
  /** Rules whose real condition fired. */
  fired: string[];
  /** Pattern matches, regardless of conditions. */
  hits: PatternHit[];
  diagnostics: Diagnostic[];
}

export type Request =
  | { type: 'generate'; id: number; spec: SpecV1; selfTest: boolean; listsBase: string }
  | { type: 'scan'; id: number; name: string; data: ArrayBuffer };

export type Response =
  | { type: 'generate'; id: number; report: Report; ms: number }
  | { type: 'scan'; id: number; scan: ScanReport }
  | { type: 'error'; id: number; message: string };
