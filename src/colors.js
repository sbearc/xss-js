/**
 * colors.js — tiny ANSI color helper. Respects NO_COLOR and non-TTY output
 * so piped/redirected output stays clean for scripts and reports.
 */
const CODES = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  blue: '\x1b[34m', magenta: '\x1b[35m', cyan: '\x1b[36m', gray: '\x1b[90m',
};

export function createPalette({ enabled } = {}) {
  const on = enabled ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const wrap = (code) => (text) => (on ? `${CODES[code]}${text}${CODES.reset}` : String(text));
  return Object.fromEntries(Object.keys(CODES).filter((k) => k !== 'reset').map((k) => [k, wrap(k)]));
}

export const severityColor = (palette, severity) => ({
  info: palette.gray, low: palette.blue, medium: palette.yellow,
  high: palette.red, critical: palette.magenta,
}[String(severity).toLowerCase()] ?? palette.gray);
