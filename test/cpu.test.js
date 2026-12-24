import test from 'node:test';
import assert from 'node:assert/strict';
import { defaultConcurrency, innerConcurrency, browserConcurrency, createSemaphore } from '../src/cpu.js';

test('cpu-safe defaults scale with cores and stay capped', () => {
  assert.equal(defaultConcurrency(1), 2);
  assert.equal(defaultConcurrency(4), 2);
  assert.equal(defaultConcurrency(8), 4);
  assert.equal(defaultConcurrency(32), 6); // never the old 50
  assert.equal(defaultConcurrency(Number.NaN), 2);
  assert.equal(innerConcurrency(50), 2);
  assert.equal(innerConcurrency(2), 2);
  assert.equal(browserConcurrency(50), 2);
  assert.equal(browserConcurrency(2), 1);
  assert.equal(browserConcurrency(1), 1);
});

test('semaphore caps simultaneous Chromium verifies', async () => {
  const sem = createSemaphore(2);
  let active = 0;
  let peak = 0;
  const job = () => sem.run(async () => {
    active++;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 20));
    active--;
    return true;
  });
  const results = await Promise.all([job(), job(), job(), job(), job()]);
  assert.deepEqual(results, [true, true, true, true, true]);
  assert.equal(peak, 2);
  assert.equal(sem.active, 0);
  assert.equal(sem.queued, 0);
});
