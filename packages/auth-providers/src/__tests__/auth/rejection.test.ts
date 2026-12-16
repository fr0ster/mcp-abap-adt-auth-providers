import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { inspect } from 'node:util';
import {
  AuthProviderFailure,
  blamesCredential,
  logFields,
  renderDiagnostics,
} from '@mcp-abap-adt/auth-errors';
import type {
  IAuthRefusal,
  IAuthRejection,
} from '@mcp-abap-adt/interfaces-auth';
import { readRejection, refuseFor, rejectionCause } from '../../auth/rejection';
import {
  cases,
  caseTitle,
  contains,
  matchObject,
  matchText,
  notContains,
} from '../helpers/expectations';
import { minted, mintedRefusal } from '../helpers/minted';
import { flipping, noAuthorityError } from '../helpers/rfcErrors';

/** Every rendering of a refusal a consumer may print or log. */
function renderings(refusal: IAuthRefusal): string[] {
  const error = minted(refusal);
  const failure = new AuthProviderFailure(error);
  return [
    JSON.stringify(error),
    inspect(error, { depth: null, showHidden: true }),
    JSON.stringify(logFields(error)),
    String(renderDiagnostics(error)),
    failure.message,
    String(failure),
    inspect(failure, { depth: null, showHidden: true }),
  ];
}

describe('the RFC key of a rejection: `key`, else `codeString`', () => {
  it("the reporter's error at logon → system-refused rfc-failure (RFC_ABAP_RUNTIME_FAILURE), the credential not blamed, the SDK text nowhere", () => {
    const rejection: IAuthRejection = {
      at: 'logon',
      error: noAuthorityError(),
    };
    const read = readRejection(rejection);
    assert.equal(read.verdict, 'not-credential');
    if (read.verdict !== 'not-credential') return;
    const error = minted(read.refusal);
    assert.equal(error.kind, 'system-refused');
    assert.deepEqual(error.facts, {
      verdict: 'rfc-failure',
      rfcKey: 'RFC_ABAP_RUNTIME_FAILURE',
      at: 'logon',
    });
    assert.equal(
      error.reason,
      'the RFC logon failed (RFC_ABAP_RUNTIME_FAILURE), not as a credential refusal',
    );
    assert.equal(blamesCredential(error), false);
    for (const text of renderings(read.refusal)) {
      notContains(text, 'RFCPING');
      notContains(text, 'RFC_NO_AUTHORITY');
      notContains(text, 'No RFC authorization');
    }
    // A provider that cannot renew relays the same refusal.
    assert.deepEqual(refuseFor(rejection, 'user-password'), {
      ok: false,
      refusal: read.refusal,
    });
  });

  it('rejectionCause carries the same reading and key', () => {
    const cause = rejectionCause({ at: 'logon', error: noAuthorityError() });
    matchObject(cause, {
      trigger: 'rejected',
      reading: 'not-credential',
      at: 'logon',
      rfcKey: 'RFC_ABAP_RUNTIME_FAILURE',
    });
    assert.equal(Object.hasOwn(cause, 'status'), false);
  });

  it('codeString RFC_LOGON_FAILURE beside a foreign key → the credential', () => {
    const rejection: IAuthRejection = {
      at: 'logon',
      error: {
        key: 'SOME_ABAP_EXCEPTION',
        codeString: 'RFC_LOGON_FAILURE',
        message: 'SECRET',
      },
    };
    assert.deepEqual(readRejection(rejection), { verdict: 'credential' });
    matchObject(rejectionCause(rejection), {
      reading: 'credential',
      rfcKey: 'RFC_LOGON_FAILURE',
    });
    assert.equal(
      mintedRefusal(refuseFor(rejection, 'user-password')).kind,
      'credential-refused',
    );
  });

  it('an allowlisted key wins over codeString', () => {
    const read = readRejection({
      at: 'logon',
      error: {
        key: 'RFC_COMMUNICATION_FAILURE',
        codeString: 'RFC_LOGON_FAILURE',
      },
    });
    assert.equal(read.verdict, 'not-credential');
    if (read.verdict !== 'not-credential') return;
    matchObject(read.refusal.facts, { rfcKey: 'RFC_COMMUNICATION_FAILURE' });
  });

  it('a throwing key getter reads as absent: codeString is still read', () => {
    const error = {
      get key(): string {
        throw new Error('SECRET');
      },
      codeString: 'RFC_LOGON_FAILURE',
    };
    assert.deepEqual(readRejection({ at: 'logon', error }), {
      verdict: 'credential',
    });
  });

  for (const [caseIndex, caseRow] of cases([
    [
      'a codeString off the allowlist',
      { key: 'RFC_NO_AUTHORITY', codeString: 'X', message: 'SECRET' },
    ],
    [
      'a throwing codeString getter',
      {
        key: 'RFC_NO_AUTHORITY',
        get codeString(): string {
          throw new Error('SECRET');
        },
      },
    ],
    ['a codeString that is not a string', { codeString: 3 }],
  ]).entries()) {
    const [_, error] = caseRow;
    it(caseTitle('%s → unknown, no key', caseRow, caseIndex), () => {
      const rejection: IAuthRejection = { at: 'logon', error };
      assert.deepEqual(readRejection(rejection), { verdict: 'unknown' });
      assert.deepEqual(rejectionCause(rejection), {
        trigger: 'rejected',
        reading: 'unknown',
        at: 'logon',
      });
    });
  }
});

const at = (
  status: number | undefined,
  error: unknown = new Error('SECRET'),
): IAuthRejection =>
  // As a consumer builds it: `status: undefined` present when there is none.
  ({ at: 'request', status, error }) as IAuthRejection;

describe('readRejection — only a refused credential is the credential', () => {
  it('401 is the credential', () => {
    assert.deepEqual(readRejection(at(401)), { verdict: 'credential' });
  });

  it('RFC_LOGON_FAILURE is the credential', () => {
    assert.deepEqual(
      readRejection({ at: 'logon', error: { key: 'RFC_LOGON_FAILURE' } }),
      { verdict: 'credential' },
    );
  });

  for (const [caseIndex, caseRow] of cases([
    [403, /accepted, but the user is not authorized \(403\)/, /authorizations/],
    [
      302,
      /redirected instead of accepting the credential \(302\)/,
      /logon procedure/,
    ],
    [503, /the system failed \(503\), not the credential/, /try again later/],
    [
      404,
      /the system answered 404, which is not a credential refusal/,
      undefined,
    ],
  ]).entries()) {
    const [status, reason, hint] = caseRow;
    it(caseTitle('%i is not the credential', caseRow, caseIndex), () => {
      const read = readRejection(at(status));
      assert.equal(read.verdict, 'not-credential');
      if (read.verdict !== 'not-credential') return;
      matchText(read.refusal.reason, reason);
      if (hint) matchText(read.refusal.hint, hint);
      else assert.equal(read.refusal.hint, undefined);
    });
  }

  it('another allowlisted RFC key is not the credential, and is named', () => {
    const read = readRejection({
      at: 'logon',
      error: { key: 'RFC_COMMUNICATION_FAILURE', message: 'SECRET' },
    });
    assert.deepEqual(read, {
      verdict: 'not-credential',
      refusal: {
        kind: 'system-refused',
        facts: {
          verdict: 'rfc-failure',
          rfcKey: 'RFC_COMMUNICATION_FAILURE',
          at: 'logon',
        },
        reason:
          'the RFC logon failed (RFC_COMMUNICATION_FAILURE), not as a credential refusal',
      },
    });
  });

  it('an RFC key at a request says call, not logon', () => {
    const read = readRejection({
      at: 'request',
      error: { key: 'RFC_ABAP_RUNTIME_FAILURE' },
    });
    assert.equal(
      read.verdict === 'not-credential' && read.refusal.reason,
      'the RFC call failed (RFC_ABAP_RUNTIME_FAILURE), not as a credential refusal',
    );
  });

  for (const [caseIndex, caseRow] of cases([
    ['no status, no key', at(undefined)],
    ['a key off the allowlist', { at: 'logon', error: { key: 'SECRET_KEY' } }],
    ['a status that is not an HTTP status', at(99)],
    ['a fractional status', at(401.5)],
    ['no rejection at all', undefined],
  ]).entries()) {
    const [_, rejection] = caseRow;
    it(caseTitle('%s cannot be told', caseRow, caseIndex), () => {
      assert.deepEqual(readRejection(rejection as IAuthRejection), {
        verdict: 'unknown',
      });
    });
  }

  it('nothing from the error reaches a refusal', () => {
    for (const status of [302, 403, 404, 503]) {
      assert.doesNotMatch(JSON.stringify(readRejection(at(status))), /SECRET/);
    }
  });
});

describe('a rejection is read once: the reading and the cause agree', () => {
  it('a key that changes on the second read: the cause names the key the reading used', () => {
    const error = flipping({
      key: ['RFC_COMMUNICATION_FAILURE', 'RFC_LOGON_FAILURE'],
    });
    const cause = rejectionCause({ at: 'logon', error: error.value });
    matchObject(cause, { reading: 'not-credential' });
    matchObject(cause, {
      rfcKey: 'RFC_COMMUNICATION_FAILURE',
      refusal: { facts: { rfcKey: 'RFC_COMMUNICATION_FAILURE' } },
    });
    assert.deepEqual(error.reads, { key: 1 });
  });

  it('a refused credential stays refused when the key changes afterwards', () => {
    const error = flipping({
      key: ['RFC_LOGON_FAILURE', 'RFC_COMMUNICATION_FAILURE'],
    });
    matchObject(rejectionCause({ at: 'logon', error: error.value }), {
      reading: 'credential',
      rfcKey: 'RFC_LOGON_FAILURE',
    });
    assert.deepEqual(error.reads, { key: 1 });
  });

  it('a codeString that changes on the second read: one read of each field', () => {
    const error = flipping({
      key: ['RFC_NO_AUTHORITY', 'RFC_LOGON_FAILURE'],
      codeString: ['RFC_ABAP_RUNTIME_FAILURE', 'RFC_LOGON_FAILURE'],
    });
    const cause = rejectionCause({ at: 'logon', error: error.value });
    matchObject(cause, { reading: 'not-credential' });
    matchObject(cause, {
      rfcKey: 'RFC_ABAP_RUNTIME_FAILURE',
      refusal: { facts: { rfcKey: 'RFC_ABAP_RUNTIME_FAILURE' } },
    });
    assert.deepEqual(error.reads, { key: 1, codeString: 1 });
  });

  it('the moment and the status are read once too, in the cause and in refuseFor', () => {
    const forCause = flipping({ at: ['logon', 'request'], status: [403, 401] });
    const cause = rejectionCause(forCause.value as unknown as IAuthRejection);
    matchObject(cause, {
      reading: 'not-credential',
      at: 'logon',
      status: 403,
      refusal: { facts: { verdict: 'not-authorized', at: 'logon' } },
    });
    assert.deepEqual(forCause.reads, { at: 1, status: 1 });

    const forRefusal = flipping({
      at: ['logon', 'request'],
      status: [401, 403],
    });
    const refused = mintedRefusal(
      refuseFor(forRefusal.value as unknown as IAuthRejection, 'user-password'),
    );
    assert.equal(refused.kind, 'credential-refused');
    matchObject(refused.facts, { at: 'logon' });
    assert.deepEqual(forRefusal.reads, { at: 1, status: 1 });
  });
});
