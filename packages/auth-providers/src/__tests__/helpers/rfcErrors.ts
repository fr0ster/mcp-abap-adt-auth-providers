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
