import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createProgressReporter } from '../src/progress.js';

test('progress: percent monotonic across targets, spinner cleared before lines', () => {
  const writes = [];
  const stream = { isTTY: true, columns: 80, write: (s) => writes.push(s) };
  const progress = createProgressReporter({ stream, isTTY: true, columns: 80, intervalMs: 10000 });
  progress.start();
  // Per-target stages interleaved like a crawl: 75 -> 94 -> 96 -> next page 5/75.
  for (const [percent, message] of [
    [5, 'lab mode'], [75, 'marker checks /'], [94, 'stored check'],
    [96, 'Chromium verification'], [75, 'marker checks /comments'], [5, 'lab mode'],
  ]) progress.update(percent, message);
  assert.equal(progress.percent, 96, 'displayed percent must not go backwards');
  const shown = writes.join('').match(/(\d+)%/g).map((s) => Number(s.slice(0, -1)));
  assert.ok(shown.every((p, i) => i === 0 || p >= shown[i - 1]), `monotonic: ${shown}`);
  // Width follows the terminal: no 160-char padded wrap residue.
  assert.equal(progress.width, 79);
  assert.ok(writes.every((w) => !/ {20,}/.test(w)), 'no fixed-width padding');
  // Finding/done lines clear the spinner line first.
  writes.length = 0;
  progress.printLine('✔ done http://127.0.0.1/: 3 findings');
  assert.ok(writes[0].startsWith('\r\x1b[2K'), JSON.stringify(writes));
  assert.ok(writes.some((w) => w.includes('✔ done')));
  progress.finish();
  assert.equal(progress.percent, 100);
});
