/**
 * What a rejection says about the credential — read the same way by every
 * provider in this package.
 *
 * A provider blames its credential, and a token provider renews, only when the
 * rejection says the credential was refused: a 401, or the RFC SDK's
 * RFC_LOGON_FAILURE (its `key`, else its `codeString`: `rfcKeyOf`). Anything
 * else the system said — 403, a redirect, 5xx, another status, another RFC
 * key — is answered `system-refused` with its
 * `verdict`, the status or the allowlisted key, and the moment (`at`); nothing
 * is renewed: a new credential would be refused the same way. A rejection that
 * carries neither is `unknown`, and each provider decides what that means for
 * it.
 *
 * The refusals are minted by auth-errors.
 */

import { authError, httpStatus, isRfcKey } from '@mcp-abap-adt/auth-errors';
import type {
  AuthOutcome,
  CredentialKind,
  IAuthRefusal,
  IAuthRejection,
  RenewalCause,
  RfcKey,
} from '@mcp-abap-adt/interfaces-auth';
import { readSafely } from './knownCodes';

export type RejectionReading =
  | { readonly verdict: 'credential' }
  | { readonly verdict: 'unknown' }
  | { readonly verdict: 'not-credential'; readonly refusal: IAuthRefusal };

const CREDENTIAL: RejectionReading = Object.freeze({ verdict: 'credential' });
const UNKNOWN: RejectionReading = Object.freeze({ verdict: 'unknown' });

type Moment = 'logon' | 'request';

/** The moment of a rejection; anything but a request reads as a logon, as in 5.4.2. */
export function momentOf(rejection: IAuthRejection | undefined): Moment {
  return rejection?.at === 'request' ? 'request' : 'logon';
}

function fromStatus(status: number, at: Moment): RejectionReading {
  if (status === 401) return CREDENTIAL;
  const checked = httpStatus(status);
  if (checked === undefined) return UNKNOWN;
  const verdict =
    status === 403
      ? 'not-authorized'
      : status >= 300 && status < 400
        ? 'redirected'
        : status >= 500
          ? 'system-failed'
          : 'other-status';
  return {
    verdict: 'not-credential',
    refusal: authError['system-refused']({ verdict, status: checked, at }),
  };
}

/**
 * The RFC key of a rejection's error: the RFC SDK's `key` when it is on the
 * allowlist, else its `codeString` when that is. For an error the system
 * raised (an ABAP exception) `key` is the exception's name, which the
 * allowlist may not hold (`RFC_NO_AUTHORITY`); `codeString` is the SDK's
 * name of its return code, computed by the SDK itself. `error` is typed
 * `unknown`: both fields read guarded.
 */
export function rfcKeyOf(error: unknown): RfcKey | undefined {
  const key = readSafely(error, 'key');
  if (isRfcKey(key)) return key;
  const codeString = readSafely(error, 'codeString');
  return isRfcKey(codeString) ? codeString : undefined;
}

export function readRejection(
  rejection: IAuthRejection | undefined,
): RejectionReading {
  const at = momentOf(rejection);
  const status = rejection?.status;
  // The status range rule: an integer HTTP status, else none.
  if (
    status !== undefined &&
    Number.isInteger(status) &&
    status >= 100 &&
    status <= 599
  ) {
    return fromStatus(status, at);
  }
  const key = rfcKeyOf(rejection?.error);
  if (key !== undefined) {
    if (key === 'RFC_LOGON_FAILURE') return CREDENTIAL;
    return {
      verdict: 'not-credential',
      refusal: authError['system-refused']({
        verdict: 'rfc-failure',
        rfcKey: key,
        at,
      }),
    };
  }
  return UNKNOWN;
}

/**
 * A rejection as the cause of a renewal: rule 5's reading —
 * `not-credential` with its `system-refused` refusal, what a `stop` answers —
 * the moment, and the allowlisted status or RFC key. A reading the renewal
 * strategy receives, not a guard. Frozen: the strategy cannot change
 * what the provider reads back.
 */
export function rejectionCause(
  rejection: IAuthRejection | undefined,
): RenewalCause {
  const read = readRejection(rejection);
  const status = rejection?.status;
  const checked =
    status !== undefined && Number.isInteger(status)
      ? httpStatus(status)
      : undefined;
  const key = rfcKeyOf(rejection?.error);
  return Object.freeze({
    trigger: 'rejected',
    reading: read.verdict,
    ...(read.verdict === 'not-credential' ? { refusal: read.refusal } : {}),
    at: momentOf(rejection),
    ...(checked === undefined ? {} : { status: checked }),
    ...(key === undefined ? {} : { rfcKey: key }),
  });
}

/** The neutral refusal for a rejection that cannot be told: `system-refused` `unknown`. */
export function unknownRefusal(
  rejection: IAuthRejection | undefined,
): IAuthRefusal {
  return authError['system-refused']({
    verdict: 'unknown',
    at: momentOf(rejection),
  });
}

/**
 * A provider that cannot renew: `credential-refused` naming its credential
 * and the moment when the credential was refused, the neutral
 * `system-refused` error otherwise.
 */
export function refuseFor(
  rejection: IAuthRejection | undefined,
  credential: CredentialKind,
): AuthOutcome {
  const read = readRejection(rejection);
  if (read.verdict === 'credential') {
    return {
      ok: false,
      refusal: authError['credential-refused']({
        credential,
        at: momentOf(rejection),
      }),
    };
  }
  if (read.verdict === 'not-credential') {
    return { ok: false, refusal: read.refusal };
  }
  return { ok: false, refusal: unknownRefusal(rejection) };
}
