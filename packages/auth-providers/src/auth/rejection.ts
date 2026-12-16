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

export type Moment = 'logon' | 'request';

/**
 * What a rejection carries, read once: the moment, the status and the RFC
 * key. Every verdict, refusal and renewal cause is derived from this one
 * snapshot, so a value that changes between reads (a getter on the error)
 * cannot make the reading and what is reported of it disagree.
 */
export interface RejectionFacts {
  readonly at: Moment;
  readonly status: number | undefined;
  readonly rfcKey: RfcKey | undefined;
}

/** The moment of a rejection; anything but a request reads as a logon, as in 5.4.2. */
export function momentOf(rejection: IAuthRejection | undefined): Moment {
  return rejection?.at === 'request' ? 'request' : 'logon';
}

/**
 * The RFC key of a rejection's error: the RFC SDK's `key` when it is on the
 * allowlist, else its `codeString` when that is. For an error the system
 * raised (an ABAP exception) `key` is the exception's name, which the
 * allowlist may not hold (`RFC_NO_AUTHORITY`); `codeString` is the SDK's
 * name of its return code, computed by the SDK itself. `error` is typed
 * `unknown`: each field read once, guarded.
 */
function rfcKeyOf(error: unknown): RfcKey | undefined {
  const key = readSafely(error, 'key');
  if (isRfcKey(key)) return key;
  const codeString = readSafely(error, 'codeString');
  return isRfcKey(codeString) ? codeString : undefined;
}

/** The status range rule: an integer HTTP status decides the verdict alone. */
function decidingStatus(status: number | undefined): status is number {
  return (
    status !== undefined &&
    Number.isInteger(status) &&
    status >= 100 &&
    status <= 599
  );
}

/**
 * The snapshot of the parts of a rejection, each read once. A status that
 * decides the verdict is read first and alone: the error (`error()`) is then
 * not read at all, so nothing in it — not even a throw — changes what the
 * status decided, as before 8.0.2. Otherwise the error is read once, for its
 * RFC key.
 */
export function factsOf(
  at: IAuthRejection['at'] | undefined,
  status: number | undefined,
  error: () => unknown,
): RejectionFacts {
  return Object.freeze({
    at: at === 'request' ? 'request' : 'logon',
    status,
    rfcKey: decidingStatus(status) ? undefined : rfcKeyOf(error()),
  });
}

/** The snapshot of a rejection: each field read at most once. */
export function rejectionFacts(
  rejection: IAuthRejection | undefined,
): RejectionFacts {
  return factsOf(rejection?.at, rejection?.status, () => rejection?.error);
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

/** Rule 5's reading of a snapshot. */
export function readFacts(facts: RejectionFacts): RejectionReading {
  const { at, status, rfcKey } = facts;
  if (decidingStatus(status)) return fromStatus(status, at);
  if (rfcKey !== undefined) {
    if (rfcKey === 'RFC_LOGON_FAILURE') return CREDENTIAL;
    return {
      verdict: 'not-credential',
      refusal: authError['system-refused']({
        verdict: 'rfc-failure',
        rfcKey,
        at,
      }),
    };
  }
  return UNKNOWN;
}

export function readRejection(
  rejection: IAuthRejection | undefined,
): RejectionReading {
  return readFacts(rejectionFacts(rejection));
}

/**
 * A rejection as the cause of a renewal: rule 5's reading —
 * `not-credential` with its `system-refused` refusal, what a `stop` answers —
 * the moment, and the allowlisted status or RFC key, all from one snapshot.
 * A reading the renewal strategy receives, not a guard. Frozen: the strategy
 * cannot change what the provider reads back.
 */
export function rejectionCause(
  rejection: IAuthRejection | undefined,
): RenewalCause {
  const facts = rejectionFacts(rejection);
  const read = readFacts(facts);
  const checked =
    facts.status !== undefined && Number.isInteger(facts.status)
      ? httpStatus(facts.status)
      : undefined;
  return Object.freeze({
    trigger: 'rejected',
    reading: read.verdict,
    ...(read.verdict === 'not-credential' ? { refusal: read.refusal } : {}),
    at: facts.at,
    ...(checked === undefined ? {} : { status: checked }),
    ...(facts.rfcKey === undefined ? {} : { rfcKey: facts.rfcKey }),
  });
}

/** The neutral refusal at a moment: `system-refused` `unknown`. */
export function unknownAt(at: Moment): IAuthRefusal {
  return authError['system-refused']({ verdict: 'unknown', at });
}

/** The neutral refusal for a rejection that cannot be told: `system-refused` `unknown`. */
export function unknownRefusal(
  rejection: IAuthRejection | undefined,
): IAuthRefusal {
  return unknownAt(momentOf(rejection));
}

/**
 * A provider that cannot renew: `credential-refused` naming its credential
 * and the moment when the credential was refused, the neutral
 * `system-refused` error otherwise — all from one snapshot.
 */
export function refuseFor(
  rejection: IAuthRejection | undefined,
  credential: CredentialKind,
): AuthOutcome {
  const facts = rejectionFacts(rejection);
  const read = readFacts(facts);
  if (read.verdict === 'credential') {
    return {
      ok: false,
      refusal: authError['credential-refused']({ credential, at: facts.at }),
    };
  }
  if (read.verdict === 'not-credential') {
    return { ok: false, refusal: read.refusal };
  }
  return { ok: false, refusal: unknownAt(facts.at) };
}
