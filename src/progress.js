/**
 * progress.js — terminal progress reporter for autoscan.
 *
 * Fixes the paydo output class:
 *  - Percent is overall-monotonic: per-target stages (5%…100% per crawled
 *    page, concurrent targets interleaving) never make the displayed
 *    percent go backwards. Per-target "done" (100%) is capped at 99%
 *    overall until finish() — the scan is not done when page 1 is.
 *  - Spinner line is cleared (ANSI erase-line) before any finding/done
 *    line prints, and redraws are throttled.
 *  - Line width follows the terminal (columns-1, max 160): padding to a
 *    fixed 160 chars wraps on narrower terminals and \r then only
 *    returns to the start of the wrapped visual line, leaving the
 *    spinner-frame residue seen in pasted output.
 */
export function createProgressReporter({
  stream = process.stdout,
  isTTY = Boolean(stream.isTTY),
  columns = stream.columns ?? 120,
  intervalMs = 150,
} = {}) {
  const width = Math.max(20, Math.min(160, (columns || 120) - 1));
  const frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
  let frameIdx = 0;
  let highWater = 0;
  let message = 'scanning…';
  let timer = null;
  let lastDrawn = '';

  const render = () => {
    if (!isTTY) return;
    const line = `${frames[frameIdx++ % frames.length]} ${highWater}% ${message}`.slice(0, width);
    if (line === lastDrawn) return;
    lastDrawn = line;
    stream.write(`\r\x1b[2K${line}`);
  };
  const clearLine = () => {
    if (!isTTY) return;
    lastDrawn = '';
    stream.write('\r\x1b[2K');
  };

  return {
    start() {
      if (!isTTY || timer) return;
      render();
      timer = setInterval(render, intervalMs);
      timer.unref?.();
    },
    /** percent is per-target stage percent; display never goes backwards. */
    update(percent, msg) {
      if (msg) message = msg;
      const p = Number.isFinite(percent) ? percent : highWater;
      highWater = Math.max(highWater, Math.min(99, p));
      render();
    },
    /** Print a permanent line (finding/done) with the spinner cleared first. */
    printLine(line) {
      clearLine();
      stream.write(`${line}\n`);
      render();
    },
    /** Run a synchronous multi-line print with the spinner cleared first. */
    print(fn) {
      clearLine();
      fn();
      render();
    },
    finish() {
      if (timer) { clearInterval(timer); timer = null; }
      highWater = 100;
      clearLine();
    },
    get percent() { return highWater; },
    get width() { return width; },
  };
}
