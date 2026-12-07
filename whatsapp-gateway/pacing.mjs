// Per-session send pacing and idempotency. A member's number sends one message at a time with a human-like gap, and a
// repeated request (same idempotency key) returns the first send instead of delivering twice.

export class BusyError extends Error { constructor() { super('busy'); this.code = 'busy'; } }

/** Serialises sends for one session: minimum gap plus random jitter between messages, and a bounded queue. */
export class Pacer {
  constructor({ minGapMs = 4000, jitterMs = 3000, maxQueue = 20, now = () => Date.now(), sleep = ms => new Promise(r => setTimeout(r, ms)), random = Math.random } = {}) {
    Object.assign(this, { minGapMs, jitterMs, maxQueue, now, sleep, random });
    this.tail = Promise.resolve();
    this.queued = 0;
    this.lastSentAt = 0;
  }
  /** Runs `task` after the pacing gap. Rejects with BusyError when too many sends are already waiting. */
  run(task) {
    if (this.queued >= this.maxQueue) return Promise.reject(new BusyError());
    this.queued++;
    const result = this.tail.then(async () => {
      const gap = this.minGapMs + Math.floor(this.random() * this.jitterMs);
      const wait = this.lastSentAt + gap - this.now();
      if (wait > 0) await this.sleep(wait);
      try { return await task(); } finally { this.lastSentAt = this.now(); }
    }).finally(() => { this.queued--; });
    this.tail = result.catch(() => undefined);
    return result;
  }
}

/** Remembers recent sends by key (48 h, capped) and shares one in-flight send between concurrent duplicates. */
export class IdempotencyStore {
  constructor({ ttlMs = 48 * 3600_000, max = 500, now = () => Date.now(), entries = [] } = {}) {
    Object.assign(this, { ttlMs, max, now });
    this.done = new Map(entries);
    this.inflight = new Map();
    this.prune();
  }
  prune() {
    const cutoff = this.now() - this.ttlMs;
    for (const [key, value] of this.done) if (value.at < cutoff) this.done.delete(key);
    while (this.done.size > this.max) this.done.delete(this.done.keys().next().value);
  }
  toJSON() { return [...this.done]; }
  /** `send` runs at most once per key; failures are not remembered, so a failed send can be retried by the caller. */
  async once(key, send, onChange = () => {}) {
    const known = this.done.get(key);
    if (known) return known.result;
    const running = this.inflight.get(key);
    if (running) return running;
    const promise = (async () => {
      const result = await send();
      this.done.set(key, { at: this.now(), result });
      this.prune();
      onChange();
      return result;
    })().finally(() => this.inflight.delete(key));
    this.inflight.set(key, promise);
    return promise;
  }
}
