import assert from 'node:assert/strict';
import { describe, it, mock } from 'node:test';
import { blamesCredential } from '@mcp-abap-adt/auth-errors';
import type {
  IAuthProvider,
  IAuthRejection,
  ITokenResult,
  OAuth2GrantType,
} from '@mcp-abap-adt/interfaces-auth';
import * as surface from '../index';
import { refreshThenLogin } from '../renewal';
import {
  cases,
  caseTitle,
  contains,
  matchObject,
  matchText,
} from './helpers/expectations';
import { minted } from './helpers/minted';
import { noAuthorityError } from './helpers/rfcErrors';
import { recordingTargets } from './helpers/targets';
import { fakeSystem, peLibrary } from './snc/fakeSystem';

const r401: IAuthRejection = { at: 'request', status: 401, error: {} };
const logonRefused: IAuthRejection = {
  at: 'logon',
  error: { key: 'RFC_LOGON_FAILURE' },
};
const r403: IAuthRejection = { at: 'request', status: 403, error: {} };
const r302: IAuthRejection = { at: 'request', status: 302, error: {} };
const r503: IAuthRejection = { at: 'request', status: 503, error: {} };
const network: IAuthRejection = {
  at: 'logon',
  error: { key: 'RFC_COMMUNICATION_FAILURE', message: 'partner not reached' },
};
const unknownLogon: IAuthRejection = { at: 'logon', error: new Error('?') };
/** #490: the RFC key read from `codeString` when `key` is off the allowlist. */
const noAuthority: IAuthRejection = { at: 'logon', error: noAuthorityError() };
const logonRefusedByCode: IAuthRejection = {
  at: 'logon',
  error: { key: 'SOME_ABAP_EXCEPTION', codeString: 'RFC_LOGON_FAILURE' },
};

const refusal = async (p: IAuthProvider, r: IAuthRejection) => {
  const outcome = await p.rejected(r);
  assert.equal(outcome.ok, false);
  return outcome.ok ? undefined : outcome.refusal;
};

for (const [caseIndex, caseRow] of (
  [
    [
      'basic',
      () => new surface.BasicAuthProvider('u', 'p'),
      'the user or password was refused',
    ],
    [
      'certificate',
      () =>
        new surface.CertificateAuthProvider(
          { load: async () => ({ cert: 'C', key: 'K' }) },
          { url: 'https://h', authType: 'certificate' },
        ),
      'the client certificate was refused',
    ],
    [
      'saml cookies',
      () => new surface.SamlAuthProvider('MYSAPSSO2=x'),
      'the SAML session was refused or has expired',
    ],
    [
      'token fixed',
      () => surface.TokenAuthProvider.fixed('t'),
      'the token was refused',
    ],
  ] as const
).entries()) {
  const [_, make, blame] = caseRow;
  describe(
    caseTitle(
      '%s blames its credential only when it was refused',
      caseRow,
      caseIndex,
    ),
    () => {
      for (const [caseIndex, caseRow] of cases([
        ['401', r401],
        ['RFC_LOGON_FAILURE', logonRefused],
        ['codeString RFC_LOGON_FAILURE', logonRefusedByCode],
      ]).entries()) {
        const [_, r] = caseRow;
        it(caseTitle('%s → its own refusal', caseRow, caseIndex), async () => {
          assert.equal((await refusal(make(), r))?.reason, blame);
        });
      }

      for (const [caseIndex, caseRow] of cases([
        ['403', r403, /not authorized \(403\)/],
        ['302', r302, /redirected .* \(302\)/],
        ['503', r503, /failed \(503\), not the credential/],
        ['a network failure', network, /RFC_COMMUNICATION_FAILURE/],
        [
          'no RFC authorization',
          noAuthority,
          /^the RFC logon failed \(RFC_ABAP_RUNTIME_FAILURE\), not as a credential refusal$/,
        ],
        [
          'an unknown logon failure',
          unknownLogon,
          /^the logon failed \(unknown error\)$/,
        ],
      ]).entries()) {
        const [_, r, reason] = caseRow;
        it(
          caseTitle('%s → a neutral refusal', caseRow, caseIndex),
          async () => {
            const got = await refusal(make(), r);
            matchText(got?.reason, reason);
            assert.notEqual(got?.reason, blame);
          },
        );
      }
    },
  );
}

describe('TokenAuthProvider.from renews only a refused credential', () => {
  const make = () => {
    const refreshToken = mock.fn(async () => 'NEW');
    const p = surface.TokenAuthProvider.from({
      getToken: async () => 'OLD',
      refreshToken,
    });
    return { p, refreshToken };
  };

  for (const [caseIndex, caseRow] of cases([
    ['401', r401],
    ['RFC_LOGON_FAILURE', logonRefused],
    ['codeString RFC_LOGON_FAILURE', logonRefusedByCode],
    ['an unknown logon failure', unknownLogon],
  ]).entries()) {
    const [_, r] = caseRow;
    it(caseTitle('%s → renews → Ok', caseRow, caseIndex), async () => {
      const { p, refreshToken } = make();
      await p.authorize(recordingTargets().requestTarget);
      assert.deepEqual(await p.rejected(r), { ok: true });
      assert.equal(refreshToken.mock.callCount(), 1);
    });
  }

  for (const [caseIndex, caseRow] of cases([
    ['403', r403],
    ['302', r302],
    ['503', r503],
    ['a network failure', network],
    ['no RFC authorization', noAuthority],
  ]).entries()) {
    const [_, r] = caseRow;
    it(
      caseTitle('%s → no renewal, a neutral refusal', caseRow, caseIndex),
      async () => {
        const { p, refreshToken } = make();
        await p.authorize(recordingTargets().requestTarget);
        assert.equal((await p.rejected(r)).ok, false);
        assert.equal(refreshToken.mock.callCount(), 0);
      },
    );
  }
});

class CountingTokenProvider extends surface.BaseTokenProvider {
  login = mock.fn(
    async (): Promise<ITokenResult> => ({
      authorizationToken: `T${this.login.mock.calls.map((call) => call.arguments).length}`,
      refreshToken: 'R',
      authType: 'client_credentials',
      tokenType: 'opaque',
      expiresAt: Date.now() + 3600_000,
    }),
  );
  refresh = mock.fn(
    async (): Promise<ITokenResult> => ({
      authorizationToken: `F${this.refresh.mock.calls.map((call) => call.arguments).length}`,
      refreshToken: 'R',
      authType: 'client_credentials',
      tokenType: 'opaque',
      expiresAt: Date.now() + 3600_000,
    }),
  );
  protected performLogin() {
    return this.login();
  }
  protected performRefresh(
    _refreshToken: string,
    _signal: AbortSignal,
    dispatched: () => void,
  ) {
    // The request leaves: the site would call this right before it.
    dispatched();
    return this.refresh();
  }
  protected getAuthType(): OAuth2GrantType {
    return 'client_credentials';
  }
}

describe('BaseTokenProvider renews only a refused credential', () => {
  for (const [caseIndex, caseRow] of cases([
    ['401', r401],
    ['RFC_LOGON_FAILURE', logonRefused],
    ['codeString RFC_LOGON_FAILURE', logonRefusedByCode],
    ['an unknown logon failure', unknownLogon],
  ]).entries()) {
    const [_, r] = caseRow;
    it(caseTitle('%s → one renewal → Ok', caseRow, caseIndex), async () => {
      const p = new CountingTokenProvider({ renewal: refreshThenLogin() });
      await p.authorize(recordingTargets().requestTarget);
      assert.deepEqual(await p.rejected(r), { ok: true });
      assert.equal(p.refresh.mock.callCount(), 1);
    });
  }

  for (const [caseIndex, caseRow] of cases([
    ['403', r403, /not authorized \(403\)/],
    ['302', r302, /redirected/],
    ['503', r503, /failed \(503\)/],
    ['a network failure', network, /RFC_COMMUNICATION_FAILURE/],
    ['no RFC authorization', noAuthority, /RFC_ABAP_RUNTIME_FAILURE/],
  ]).entries()) {
    const [_, r, reason] = caseRow;
    it(
      caseTitle('%s → no renewal, a neutral refusal', caseRow, caseIndex),
      async () => {
        const p = new CountingTokenProvider({ renewal: refreshThenLogin() });
        await p.authorize(recordingTargets().requestTarget);
        const outcome = await p.rejected(r);
        matchText(outcome.ok === false && outcome.refusal.reason, reason);
        assert.equal(p.refresh.mock.callCount(), 0);
        assert.equal(p.login.mock.callCount(), 1); // only the authorize
      },
    );
  }
});

describe('SncLogonProvider leaves a rejection that is not about the logon to the neutral words', () => {
  const SLC =
    'C:\\Program Files\\SAP\\FrontEnd\\SecureLogin\\lib\\sapcrypto.dll';
  const system = fakeSystem({
    files: { [SLC]: peLibrary('x64') },
    registry: {
      'HKLM\\Software\\SAP\\SecureLogin\\InstallPath64':
        'C:\\Program Files\\SAP\\FrontEnd\\SecureLogin\\',
    },
  });
  const make = () =>
    new surface.SncLogonProvider({
      partnerName: 'p:CN=SID',
      locator: new surface.DefaultSncLibraryLocator(system),
      probes: [new surface.SecureLoginClientProbe(system)],
    });

  it('403 on a call → the neutral refusal, not an SNC one', async () => {
    const got = await refusal(make(), r403);
    matchText(got?.reason, /not authorized \(403\)/);
  });

  it('no RFC authorization at logon (#490) → system-refused rfc-failure, not an SNC one', async () => {
    const error = minted(await refusal(make(), noAuthority));
    assert.equal(error.kind, 'system-refused');
    assert.deepEqual(error.facts, {
      verdict: 'rfc-failure',
      rfcKey: 'RFC_ABAP_RUNTIME_FAILURE',
      at: 'logon',
    });
    assert.equal(blamesCredential(error), false);
  });

  it('an unknown logon failure → system-refused unknown, as every provider', async () => {
    const error = minted(await refusal(make(), unknownLogon));
    assert.equal(error.kind, 'system-refused');
    assert.deepEqual(error.facts, { verdict: 'unknown', at: 'logon' });
    assert.equal(blamesCredential(error), false);
  });

  it('codeString RFC_LOGON_FAILURE → SNC logon refused', async () => {
    const error = minted(await refusal(make(), logonRefusedByCode));
    assert.equal(error.kind, 'snc');
    assert.equal(error.reason, 'SNC logon refused (RFC_LOGON_FAILURE)');
  });

  it('a GSS code in a communication failure is still explained', async () => {
    const got = await refusal(make(), {
      at: 'logon',
      error: {
        key: 'RFC_COMMUNICATION_FAILURE',
        message:
          'GSS-API(min): A2200019:Operation aborted by user or application',
      },
    });
    assert.equal(
      got?.reason,
      'the SNC library has no credential to present (A2200019)',
    );
  });
});

describe('a neutral refusal is system-refused and never blames the credential', () => {
  const providers: ReadonlyArray<readonly [string, () => IAuthProvider]> = [
    ['basic', () => new surface.BasicAuthProvider('u', 'p')],
    [
      'certificate',
      () =>
        new surface.CertificateAuthProvider(
          { load: async () => ({ cert: 'C', key: 'K' }) },
          { url: 'https://h', authType: 'certificate' },
        ),
    ],
    ['saml cookies', () => new surface.SamlAuthProvider('MYSAPSSO2=x')],
    ['token fixed', () => surface.TokenAuthProvider.fixed('t')],
    [
      'token provider',
      () => new CountingTokenProvider({ renewal: refreshThenLogin() }),
    ],
  ];

  for (const [caseIndex, caseRow] of providers
    .flatMap(([name, make]) =>
      (
        [
          ['403', r403, 'not-authorized'],
          ['302', r302, 'redirected'],
          ['503', r503, 'system-failed'],
          ['a network failure', network, 'rfc-failure'],
          ['no RFC authorization', noAuthority, 'rfc-failure'],
        ] as const
      ).map(([what, r, verdict]) => [name, what, make, r, verdict] as const),
    )
    .entries()) {
    const [_n, _w, make, r, verdict] = caseRow;
    it(
      caseTitle('%s, %s → system-refused %s', caseRow, caseIndex),
      async () => {
        const p = make();
        await p.authorize(recordingTargets().requestTarget);
        const error = minted(await refusal(p, r));
        assert.equal(error.kind, 'system-refused');
        matchObject(error.facts, { verdict, at: r.at });
        assert.equal(blamesCredential(error), false);
      },
    );
  }

  for (const [caseIndex, caseRow] of providers
    .filter(([name]) => name !== 'token provider')
    .map(([name, make]) => [name, make] as const)
    .entries()) {
    const [_, make] = caseRow;
    it(
      caseTitle(
        '%s, an unknown logon failure → system-refused unknown',
        caseRow,
        caseIndex,
      ),
      async () => {
        const error = minted(await refusal(make(), unknownLogon));
        assert.equal(error.kind, 'system-refused');
        assert.deepEqual(error.facts, { verdict: 'unknown', at: 'logon' });
        assert.equal(blamesCredential(error), false);
      },
    );
  }
});

describe('a status decides alone: the error is not read, so a throwing error getter changes nothing', () => {
  /** A rejection whose `error` getter throws, and counts its reads. */
  const withThrowingError = (status: number) => {
    const reads = { error: 0 };
    const rejection = { at: 'request', status };
    Object.defineProperty(rejection, 'error', {
      enumerable: true,
      get: () => {
        reads.error += 1;
        throw new Error('SECRET');
      },
    });
    return { rejection: rejection as unknown as IAuthRejection, reads };
  };
  const neutralRows = [
    [403, 'not-authorized'],
    [302, 'redirected'],
    [503, 'system-failed'],
  ] as const;

  const fixed: ReadonlyArray<readonly [string, () => IAuthProvider, string]> = [
    [
      'basic',
      () => new surface.BasicAuthProvider('u', 'p'),
      'the user or password was refused',
    ],
    [
      'certificate',
      () =>
        new surface.CertificateAuthProvider(
          { load: async () => ({ cert: 'C', key: 'K' }) },
          { url: 'https://h', authType: 'certificate' },
        ),
      'the client certificate was refused',
    ],
    [
      'saml cookies',
      () => new surface.SamlAuthProvider('MYSAPSSO2=x'),
      'the SAML session was refused or has expired',
    ],
    [
      'token fixed',
      () => surface.TokenAuthProvider.fixed('t'),
      'the token was refused',
    ],
  ];
  for (const [name, make, blame] of fixed) {
    it(`${name}: 401 → its own refusal; 403, 302, 503 → system-refused`, async () => {
      const refused = withThrowingError(401);
      assert.equal((await refusal(make(), refused.rejection))?.reason, blame);
      assert.equal(refused.reads.error, 0);
      for (const [status, verdict] of neutralRows) {
        const neutral = withThrowingError(status);
        const error = minted(await refusal(make(), neutral.rejection));
        assert.equal(error.kind, 'system-refused');
        assert.deepEqual(error.facts, { verdict, status, at: 'request' });
        assert.equal(neutral.reads.error, 0);
      }
    });
  }

  it('TokenAuthProvider.from: 401 renews; 403, 302, 503 → system-refused, no renewal', async () => {
    const refreshToken = mock.fn(async () => 'NEW');
    const p = surface.TokenAuthProvider.from({
      getToken: async () => 'OLD',
      refreshToken,
    });
    await p.authorize(recordingTargets().requestTarget);
    const renewed = withThrowingError(401);
    assert.deepEqual(await p.rejected(renewed.rejection), { ok: true });
    assert.equal(refreshToken.mock.callCount(), 1);
    assert.equal(renewed.reads.error, 0);
    for (const [status, verdict] of neutralRows) {
      const neutral = withThrowingError(status);
      const error = minted(await refusal(p, neutral.rejection));
      assert.deepEqual(error.facts, { verdict, status, at: 'request' });
      assert.equal(neutral.reads.error, 0);
    }
    assert.equal(refreshToken.mock.callCount(), 1);
  });

  it('a token provider: 401 renews; 403, 302, 503 → system-refused, no renewal', async () => {
    const p = new CountingTokenProvider({ renewal: refreshThenLogin() });
    await p.authorize(recordingTargets().requestTarget);
    const renewed = withThrowingError(401);
    assert.deepEqual(await p.rejected(renewed.rejection), { ok: true });
    assert.equal(p.refresh.mock.callCount(), 1);
    assert.equal(renewed.reads.error, 0);
    for (const [status, verdict] of neutralRows) {
      // A fresh provider: a rejection of the token a renewal replaced is Ok.
      const fresh = new CountingTokenProvider({ renewal: refreshThenLogin() });
      await fresh.authorize(recordingTargets().requestTarget);
      const neutral = withThrowingError(status);
      const error = minted(await refusal(fresh, neutral.rejection));
      assert.deepEqual(error.facts, { verdict, status, at: 'request' });
      assert.equal(neutral.reads.error, 0);
      assert.equal(fresh.refresh.mock.callCount(), 0);
    }
  });
});
