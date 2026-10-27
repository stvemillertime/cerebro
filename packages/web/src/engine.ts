// Main-thread client for the engine worker. A new generate request while one is running
// restarts the worker, so a slow job on a big list never blocks the next edit.
import type { SpecV1 } from '@cerebro/core';
import type { Report, Request, Response, ScanReport } from './protocol.ts';

type Without<T> = T extends unknown ? Omit<T, 'id'> : never;
type Outgoing = Without<Request>;

type Pending = { resolve: (r: Response) => void; reject: (e: Error) => void };

export class Engine {
  private worker: Worker | undefined;
  private pending = new Map<number, Pending>();
  private seq = 0;
  private generating: number | undefined;

  private spawn(): Worker {
    const w = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (ev: MessageEvent<Response>) => {
      const p = this.pending.get(ev.data.id);
      this.pending.delete(ev.data.id);
      if (ev.data.id === this.generating) this.generating = undefined;
      p?.resolve(ev.data);
    };
    w.onerror = (ev) => this.fail(new Error(ev.message || 'engine worker failed to load'));
    return w;
  }

  private fail(err: Error) {
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
    this.generating = undefined;
    this.worker?.terminate();
    this.worker = undefined;
  }

  private send(req: Outgoing): Promise<Response> {
    this.worker ??= this.spawn();
    const id = ++this.seq;
    const w = this.worker;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      const msg = { ...req, id } as Request;
      if (msg.type === 'scan') w.postMessage(msg, [msg.data]);
      else w.postMessage(msg);
    });
  }

  /** Stop whatever is running (e.g. a huge list); pending calls reject with `cancelled`. */
  cancel() {
    if (this.pending.size) this.fail(new Error('cancelled'));
  }

  async generate(spec: SpecV1, selfTest: boolean): Promise<{ report: Report; ms: number }> {
    if (this.generating !== undefined) this.cancel();
    const listsBase = new URL('lists/', document.baseURI).href;
    const p = this.send({ type: 'generate', spec, selfTest, listsBase });
    this.generating = this.seq;
    const res = await p;
    if (res.type === 'error') throw new Error(res.message);
    if (res.type !== 'generate') throw new Error('unexpected engine reply');
    return { report: res.report, ms: res.ms };
  }

  async scan(name: string, data: ArrayBuffer): Promise<ScanReport> {
    const res = await this.send({ type: 'scan', name, data });
    if (res.type === 'error') throw new Error(res.message);
    if (res.type !== 'scan') throw new Error('unexpected engine reply');
    return res.scan;
  }
}
