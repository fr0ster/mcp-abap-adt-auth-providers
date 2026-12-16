/**
 * fr0ster/mcp-abap-adt#490: the RFC SDK's error for a user without S_RFC —
 * the logon accepted, the SDK's own RFCPING refused — as the reporter saw
 * it. Its `key` is the ABAP exception's name, off the allowlist; its
 * `codeString` is the SDK's name of its return code, on it. The message is
 * the system's text, which no refusal may carry.
 */
export const NO_AUTHORITY_TEXT =
  'No RFC authorization for function module RFCPING.';

export const noAuthorityError = (): Record<string, unknown> => ({
  name: 'ABAPError',
  group: 2,
  code: 3,
  codeString: 'RFC_ABAP_RUNTIME_FAILURE',
  key: 'RFC_NO_AUTHORITY',
  message: NO_AUTHORITY_TEXT,
});

/**
 * An object whose every field answers the next of its values on each read
 * (the last one from then on), and counts the reads: a reader that reads a
 * field twice sees two different values, and the count shows it.
 */
export function flipping(values: Record<string, readonly unknown[]>): {
  readonly value: Record<string, unknown>;
  readonly reads: Record<string, number>;
} {
  const reads: Record<string, number> = {};
  const value: Record<string, unknown> = {};
  for (const [name, answers] of Object.entries(values)) {
    reads[name] = 0;
    Object.defineProperty(value, name, {
      enumerable: true,
      get: () => {
        const n = reads[name] ?? 0;
        reads[name] = n + 1;
        return answers[Math.min(n, answers.length - 1)];
      },
    });
  }
  return { value, reads };
}
