import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DefaultSncLibraryLocator } from '../../snc/DefaultSncLibraryLocator';
import { SecureLoginClientProbe } from '../../snc/SecureLoginClientProbe';
import { SncLogonProvider } from '../../snc/SncLogonProvider';
import type { SncSystem } from '../../snc/SncSystem';
import {
  cases,
  caseTitle,
  hasProperty,
  matchObject,
  stringMatching,
  thrown,
} from '../helpers/expectations';
import { configurationOf, mintedRefusal, wordsOf } from '../helpers/minted';
import { recordingTargets } from '../helpers/targets';
import { fakeSystem, peLibrary } from './fakeSystem';

const SLC = 'C:\\Program Files\\SAP\\FrontEnd\\SecureLogin\\lib\\sapcrypto.dll';
const KRB = 'C:\\Windows\\System32\\gsskrb5.dll';
const REGISTRY = {
  'HKLM\\Software\\SAP\\SecureLogin\\InstallPath64':
    'C:\\Program Files\\SAP\\FrontEnd\\SecureLogin\\',
};
const machine = () =>
  fakeSystem({
    files: { [SLC]: peLibrary('x64'), [KRB]: peLibrary('x64') },
    registry: REGISTRY,
  });
const throwingLogger = () => {
  const boom = () => {
    throw new Error('log sink down SECRET-LOG');
  };
  return { debug: boom, info: boom, warn: boom, error: boom };
};
/** What forSecureLoginClient assembles, on a fake machine. */
const snc = (
  system: SncSystem,
  extra: { sncLib?: string; qop?: string; myName?: string } = {},
) =>
  new SncLogonProvider({
    partnerName: 'p:CN=SID',
    qop: extra.qop,
    myName: extra.myName,
    locator: new DefaultSncLibraryLocator(system, extra.sncLib),
    probes: [new SecureLoginClientProbe(system)],
  });
const sdkError = {
  name: 'RfcLibError',
  message:
    '\nERROR       GSS-API(maj): Miscellaneous failure\n            GSS-API(min): A2200019:Operation aborted by user or\n',
};

describe('construction', () => {
  const parts = (s: SncSystem) => ({
    locator: new DefaultSncLibraryLocator(s),
    probes: [],
  });
  it('requires partnerName', () => {
    let thrown: unknown;
    try {
      new SncLogonProvider({ partnerName: ' ', ...parts(machine()) });
    } catch (error) {
      thrown = error;
    }
    assert.equal(configurationOf(thrown).case, 'snc-partner-name-missing');
  });
  it('names partnerName with an ASCII apostrophe', () => {
    assert.throws(
      () => new SncLogonProvider({ partnerName: ' ', ...parts(machine()) }),
      thrown("SncLogonProvider needs partnerName — the system's SNC name"),
    );
  });
  for (const [caseIndex, caseRow] of [
    '0',
    '4',
    '5',
    '6',
    '7',
    '10',
    'max',
    '',
  ].entries()) {
    const qop = caseRow;
    it(caseTitle('refuses qop %p', caseRow, caseIndex), () => {
      assert.throws(
        () =>
          new SncLogonProvider({
            partnerName: 'p:CN=SID',
            qop,
            ...parts(machine()),
          }),
        thrown(/qop/),
      );
    });
  }
  for (const [caseIndex, caseRow] of ['1', '2', '3', '8', '9'].entries()) {
    const qop = caseRow;
    it(caseTitle('accepts qop %p', caseRow, caseIndex), () => {
      assert.doesNotThrow(
        () =>
          new SncLogonProvider({
            partnerName: 'p:CN=SID',
            qop,
            ...parts(machine()),
          }),
      );
    });
  }
  it('locator and probes are required (compile-time)', () => {
    assert.notEqual(
      () =>
        // @ts-expect-error locator and probes are required
        new SncLogonProvider({ partnerName: 'p:CN=SID' }),
      undefined,
    );
  });
  it('forSecureLoginClient assembles the locator and the Secure Login Client probe', () => {
    const p = SncLogonProvider.forSecureLoginClient({
      partnerName: 'p:CN=SID',
    }) as unknown as { locator: unknown; probes: unknown[] };
    assert.ok(p.locator instanceof DefaultSncLibraryLocator);
    assert.equal(p.probes.length, 1);
    assert.ok(p.probes[0] instanceof SecureLoginClientProbe);
  });
});

describe('the four moments', () => {
  it('prepare → establish writes the SNC parameters, no user or passwd', async () => {
    const p = snc(machine());
    assert.deepEqual(await p.prepare(), { ok: true });
    const t = recordingTargets();
    assert.deepEqual(await p.establish(t.logonTarget), { ok: true });
    assert.deepEqual(t.logon.params, [
      {
        snc_mode: '1',
        snc_partnername: 'p:CN=SID',
        snc_qop: '9',
        snc_lib: SLC,
      },
    ]);
    assert.deepEqual(await p.authorize(t.requestTarget), { ok: true });
    assert.deepEqual(t.request, { headers: {}, cookies: [] });
  });
  it('snc_myname only when configured', async () => {
    const p = snc(machine(), { myName: 'p:CN=ME', qop: '8' });
    await p.prepare();
    const t = recordingTargets();
    await p.establish(t.logonTarget);
    matchObject(t.logon.params[0], {
      snc_myname: 'p:CN=ME',
      snc_qop: '8',
    });
  });
  it('an HTTP wire: the target Oops is SNC’s own', async () => {
    const p = snc(machine());
    await p.prepare();
    matchObject(
      await p.establish(
        recordingTargets({ acceptsLogonParameters: false }).logonTarget,
      ),
      {
        ok: false,
        refusal: { reason: 'this wire takes no logon parameters (HTTP)' },
      },
    );
  });
  it('a throwing target is an Oops', async () => {
    const p = snc(machine());
    await p.prepare();
    const outcome = await p.establish(
      recordingTargets({ throws: true }).logonTarget,
    );
    assert.equal(outcome.ok, false);
    assert.doesNotMatch(JSON.stringify(outcome), /SECRET-IN-TARGET/);
  });
  it('establish before prepare is an Oops', async () => {
    matchObject(
      await snc(machine()).establish(recordingTargets().logonTarget),
      { ok: false },
    );
  });
  it('SLC library → Ok: the product is named, not checked', async () => {
    assert.deepEqual(await snc(machine()).prepare(), { ok: true });
  });
  it('non-SLC library → Ok, no product named', async () => {
    assert.deepEqual(await snc(machine(), { sncLib: KRB }).prepare(), {
      ok: true,
    });
  });
  it('no candidate at all → the refusal says so; the hint needs no logger', async () => {
    const outcome = await snc(fakeSystem({ platform: 'linux' })).prepare();
    assert.deepEqual(wordsOf(outcome), {
      ok: false,
      refusal: {
        reason:
          'no usable SNC library was found: no candidate (SNC_LIB_64 and SNC_LIB are unset and no Secure Login Client installation was found)',
        hint: 'set sncLib to the SNC (GSS) library of your SNC product',
      },
    });
  });
  // The path is in the diagnostics, not the words.
  it('explicit sncLib unusable → that one source and its reason', async () => {
    const outcome = await snc(machine(), {
      sncLib: 'C:\\nope\\sapcrypto.dll',
    }).prepare();
    assert.deepEqual(wordsOf(outcome), {
      ok: false,
      refusal: {
        reason: 'no usable SNC library was found: sncLib (missing)',
        hint: 'set sncLib to the SNC (GSS) library of your SNC product',
      },
    });
    assert.deepEqual(mintedRefusal(outcome).diagnostics, {
      candidatePaths: ['C:\\nope\\sapcrypto.dll'],
    });
  });
  // The paths are in the diagnostics, not the words.
  it('automatic → every candidate, each with its fixed reason', async () => {
    const X86 =
      'C:\\Program Files (x86)\\SAP\\FrontEnd\\SecureLogin\\lib\\sapcrypto.dll';
    const TXT = 'D:\\readme.txt';
    const outcome = await snc(
      fakeSystem({
        env: { SNC_LIB_64: TXT, SNC_LIB: X86 },
        files: { [X86]: peLibrary('ia32'), [TXT]: Buffer.from('hello') },
        registry: REGISTRY,
      }),
    ).prepare();
    matchObject(outcome, {
      ok: false,
      refusal: {
        reason:
          'no usable SNC library was found: SNC_LIB_64 (not a library); SNC_LIB (wrong architecture); registry (missing)',
      },
    });
    assert.deepEqual(mintedRefusal(outcome).diagnostics, {
      candidatePaths: [TXT, X86, SLC],
    });
  });
  it('a custom locator throwing a foreign error lends no message', async () => {
    const p = new SncLogonProvider({
      partnerName: 'p:CN=SID',
      locator: {
        locate: async () => {
          throw new Error('vault said SECRET-VAULT');
        },
      },
      probes: [],
    });
    assert.doesNotMatch(JSON.stringify(await p.prepare()), /SECRET/);
  });
  it('a throwing logger never makes a method throw', async () => {
    const make = (system: SncSystem, sncLib?: string) =>
      new SncLogonProvider({
        partnerName: 'p:CN=SID',
        locator: new DefaultSncLibraryLocator(system, sncLib),
        probes: [new SecureLoginClientProbe(system)],
        logger: throwingLogger() as never,
      });
    for (const p of [
      make(machine()),
      make(machine(), 'C:\\nope.dll'),
      make(fakeSystem({ platform: 'linux' })),
    ]) {
      const outcomes = [
        await p.prepare(),
        await p.establish(recordingTargets().logonTarget),
        await p.authorize(recordingTargets().requestTarget),
        await p.rejected({ at: 'logon', error: sdkError }),
      ];
      for (const outcome of outcomes) {
        assert.equal(hasProperty(outcome, 'ok'), true);
        assert.doesNotMatch(JSON.stringify(outcome), /SECRET/);
      }
    }
    // A log sink that is down changes no answer.
    const usable = make(machine());
    assert.deepEqual(await usable.prepare(), { ok: true });
    // The path is a diagnostic, never a word.
    matchObject(await make(machine(), 'C:\\nope.dll').prepare(), {
      refusal: {
        reason: 'no usable SNC library was found: sncLib (missing)',
        diagnostics: { candidatePaths: ['C:\\nope.dll'] },
      },
    });
  });
  it('a custom locator returning a library with no archs does not throw', async () => {
    const p = new SncLogonProvider({
      partnerName: 'p:CN=SID',
      locator: { locate: async () => ({ path: KRB, archs: [] }) },
      probes: [],
      logger: { debug() {}, info() {}, warn() {}, error() {} },
    });
    assert.deepEqual(await p.prepare(), { ok: true });
    // The library is a diagnostic.
    matchObject(await p.rejected({ at: 'logon', error: 'SNCERR_INIT' }), {
      ok: false,
      refusal: {
        reason:
          'the RFC SDK could not initialise the SNC library as its SNC library (SNCERR_INIT)',
        diagnostics: { library: KRB },
      },
    });
  });
  it('a probe that throws is skipped, not a refusal', async () => {
    const p = new SncLogonProvider({
      partnerName: 'p:CN=SID',
      locator: new DefaultSncLibraryLocator(machine(), KRB),
      probes: [
        {
          product: 'Broken',
          appliesTo: async () => {
            throw new Error('SECRET');
          },
        },
      ],
    });
    assert.deepEqual(await p.prepare(), { ok: true });
  });
});

describe('rejected', () => {
  it('A2200019 → the fixed reason, asserted', async () => {
    const p = snc(machine());
    await p.prepare();
    assert.deepEqual(
      wordsOf(await p.rejected({ at: 'logon', error: sdkError })),
      {
        ok: false,
        refusal: {
          reason: 'the SNC library has no credential to present (A2200019)',
          hint: 'log on in the Secure Login Client, to the profile used for SAP applications',
        },
      },
    );
  });
  it('before prepare(): the generic hint, no throw', async () => {
    assert.deepEqual(
      wordsOf(await snc(machine()).rejected({ at: 'logon', error: sdkError })),
      {
        ok: false,
        refusal: {
          reason: 'the SNC library has no credential to present (A2200019)',
          hint: 'make sure the SNC product behind the SNC library is logged on',
        },
      },
    );
  });
  for (const [caseIndex, caseRow] of cases([
    ['a free-text name', 'SECRET-PRODUCT'],
    ['the shipped name, not the shipped probe', 'SAP Secure Login Client'],
  ]).entries()) {
    const [_, product] = caseRow;
    it(
      caseTitle(
        'a consumer probe with %s → the generic hint',
        caseRow,
        caseIndex,
      ),
      async () => {
        const p = new SncLogonProvider({
          partnerName: 'p:CN=SID',
          locator: new DefaultSncLibraryLocator(machine(), SLC),
          probes: [{ product, appliesTo: async () => true }],
        });
        await p.prepare();
        const outcome = await p.rejected({ at: 'logon', error: sdkError });
        // "The SNC library" in the hint, the path in diagnostics.
        matchObject(outcome, {
          ok: false,
          refusal: {
            hint: 'make sure the SNC product behind the SNC library is logged on',
            diagnostics: { library: SLC },
          },
        });
        assert.doesNotMatch(
          JSON.stringify(outcome),
          /SECRET|Secure Login Client/,
        );
      },
    );
  }
  for (const [caseIndex, caseRow] of cases([
    ['the SDK object', sdkError],
    [
      'an Error',
      new Error(`Failed to open RFC connection: ${JSON.stringify(sdkError)}`),
    ],
    ['a string', 'GSS-API(min): A2200019:Operation aborted'],
  ]).entries()) {
    const [_, error] = caseRow;
    it(
      caseTitle(
        'A2200019 in %s → log on in the Secure Login Client',
        caseRow,
        caseIndex,
      ),
      async () => {
        const p = snc(machine());
        await p.prepare();
        matchObject(await p.rejected({ at: 'logon', error }), {
          ok: false,
          refusal: {
            hint: stringMatching(/log on in the Secure Login Client/),
          },
        });
      },
    );
  }
  // The library is named in diagnostics, not in the words.
  it('another library: names it in diagnostics, not the Secure Login Client', async () => {
    const p = snc(machine(), { sncLib: KRB });
    await p.prepare();
    const refused = mintedRefusal(
      await p.rejected({ at: 'logon', error: sdkError }),
    );
    assert.deepEqual(refused.diagnostics, { library: KRB });
    assert.doesNotMatch(
      `${refused.reason} ${refused.hint}`,
      /gsskrb5|Secure Login Client/,
    );
  });
  // The architecture stays a word, the path is a diagnostic.
  it('SNCERR_INIT names the architecture; the library a diagnostic', async () => {
    const p = snc(machine());
    await p.prepare();
    matchObject(
      await p.rejected({
        at: 'logon',
        error: new Error('SNCERR_INIT, gssapi library invalid/missing'),
      }),
      {
        ok: false,
        refusal: {
          reason:
            'the RFC SDK could not initialise the SNC library (x64) as its SNC library (SNCERR_INIT)',
          diagnostics: { library: SLC },
        },
      },
    );
  });
  it('anything else: fixed reason, an allowlisted key only', async () => {
    const p = snc(machine());
    await p.prepare();
    assert.deepEqual(
      wordsOf(
        await p.rejected({
          at: 'logon',
          error: {
            key: 'RFC_LOGON_FAILURE',
            message: 'SECRET-SDK',
            detail: 'SECRET',
          },
        }),
      ),
      {
        ok: false,
        refusal: { reason: 'SNC logon refused (RFC_LOGON_FAILURE)' },
      },
    );
    // A rejection that cannot be told is not an SNC refusal (#490).
    assert.deepEqual(
      wordsOf(
        await p.rejected({
          at: 'logon',
          error: { key: 'SECRET_TOKEN_KEY', message: 'x' },
        }),
      ),
      {
        ok: false,
        refusal: { reason: 'the logon failed (unknown error)' },
      },
    );
    assert.deepEqual(
      wordsOf(
        await p.rejected({
          at: 'logon',
          error: new Error('SECRET-IN-MESSAGE'),
        }),
      ),
      {
        ok: false,
        refusal: { reason: 'the logon failed (unknown error)' },
      },
    );
  });
  it('a GSS code is explained before the key or codeString is read', async () => {
    const p = snc(machine());
    await p.prepare();
    matchObject(
      await p.rejected({
        at: 'logon',
        error: {
          key: 'SOME_ABAP_EXCEPTION',
          codeString: 'RFC_LOGON_FAILURE',
          message:
            'GSS-API(min): A2200019:Operation aborted by user or application',
        },
      }),
      {
        ok: false,
        refusal: {
          reason: 'the SNC library has no credential to present (A2200019)',
        },
      },
    );
  });
});
