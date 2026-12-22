/**
 * errors.js — typed errors so the CLI can print clean messages + exit codes
 * instead of stack traces for expected user mistakes.
 */
export class ToolkitError extends Error {
  constructor(message, code = 'E_TOOLKIT', hint = null) {
    super(message);
    this.name = 'ToolkitError';
    this.code = code;
    this.hint = hint;
  }
}

export function requireValue(value, label, hint = null) {
  if (value === undefined || value === null || value === '') {
    throw new ToolkitError(`Missing required value: ${label}`, 'E_USAGE', hint);
  }
  return value;
}
