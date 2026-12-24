/**
 * cpu.js — CPU-safe concurrency defaults.
 *
 * The scanner is aggressive by design, but the old default
 * (concurrency=50 targets, each spawning its own Chromium verify)
 * could pin every core on the user's PC. Defaults now scale with the
 * machine and cap the expensive parts; --concurrency still overrides.
 */
import { availableParallelism } from 'node:os';

/** Target/page concurrency default: half the cores, clamped to 2..6. */
export function defaultConcurrency(cores = availableParallelism()) {
  const n = Number.isFinite(cores) && cores > 0 ? Math.floor(cores) : 4;
  return Math.max(2, Math.min(6, Math.ceil(n / 2)));
}

/** Inner per-target pool (params/routes): never multiplies the outer pool. */
export function innerConcurrency(concurrency) {
  const n = Number.isFinite(concurrency) && concurrency > 0 ? Math.floor(concurrency) : 2;
  return Math.max(1, Math.min(2, n));
}

/** Chromium verifies are the CPU hog: 1 at once on small runs, max 2. */
export function browserConcurrency(concurrency) {
  const n = Number.isFinite(concurrency) && concurrency > 0 ? Math.floor(concurrency) : 2;
  return n <= 2 ? 1 : 2;
}

/** FIFO semaphore: run(fn) executes fn when a slot is free. */
export function createSemaphore(limit) {
  const max = Math.max(1, Math.floor(limit) || 1);
  let active = 0;
  const queue = [];
  const pump = () => {
    while (active < max && queue.length) {
      const job = queue.shift();
      active++;
      Promise.resolve()
        .then(job.fn)
        .then(job.resolve, job.reject)
        .finally(() => { active--; pump(); });
    }
  };
  return {
    run(fn) {
      return new Promise((resolve, reject) => {
        queue.push({ fn, resolve, reject });
        pump();
      });
    },
    get active() { return active; },
    get queued() { return queue.length; },
    get limit() { return max; },
  };
}
