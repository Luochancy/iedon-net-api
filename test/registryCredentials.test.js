import { expect, test } from 'bun:test';
import { queryAuthMethods, SupportedAuthType } from '../auth/registryCredentials.js';

const ASN = '4242421857';
const AUT_NUM = `aut-num: AS${ASN}\nadmin-c: FIXTURE-DN42\nmnt-by: FIXTURE-MNT`;
const CONTACT = 'person: Fixture Operator\nnic-hdl: FIXTURE-DN42\ne-mail: fixture@example.test';
const MNTNER = 'mntner: FIXTURE-MNT\nAUTH: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture fixture';
const NO_ENTRY = '%  No entries found.';

function makeApp(lookup) {
  const warnings = [];
  return {
    whois: { lookup },
    models: { peerPreferences: { findOne: async () => null } },
    settings: { mailSettings: { enableLoginByMail: true } },
    logger: { getLogger: () => ({ warn: message => warnings.push(message) }) },
    warnings,
  };
}

test('retries a transient maintainer lookup and keeps the original WHOIS object handle', async () => {
  let maintainerCalls = 0;
  const app = makeApp(async (handle, options) => {
    expect(options).toEqual({ punycode: false, follow: 0, verbose: false });
    if (handle === `AS${ASN}`) return AUT_NUM;
    if (handle === 'FIXTURE-DN42') return CONTACT;
    expect(handle).toBe('FIXTURE-MNT');
    if (++maintainerCalls === 1) return null;
    return MNTNER;
  });
  const result = await queryAuthMethods(app, ASN);
  expect(maintainerCalls).toBe(2);
  expect(result.unavailable).toBe(false);
  expect(result.availableAuthMethods.map(item => item.type)).toEqual([SupportedAuthType.EMAIL, SupportedAuthType.SSH]);
});

test('a partial or filtered maintainer result does not turn into email-only discovery', async () => {
  const app = makeApp(async handle => {
    if (handle === `AS${ASN}`) return AUT_NUM;
    if (handle === 'FIXTURE-DN42') return CONTACT;
    return 'mntner: FIXTURE-MNT\nauth: ssh-ed25519 [filtered]';
  });
  const result = await queryAuthMethods(app, ASN);
  expect(result.availableAuthMethods).toEqual([]);
  expect(result.unavailable).toBe(true);
  expect(app.warnings[0]).toContain('FIXTURE-MNT');
});

test('retries a truncated ASN record that omits its maintainer reference', async () => {
  let asnCalls = 0;
  const app = makeApp(async handle => {
    if (handle === `AS${ASN}`) return ++asnCalls === 1 ? `aut-num: AS${ASN}\ne-mail: fixture@example.test` : AUT_NUM;
    if (handle === 'FIXTURE-DN42') return CONTACT;
    return MNTNER;
  });
  const result = await queryAuthMethods(app, ASN);
  expect(asnCalls).toBe(2);
  expect(result.availableAuthMethods.map(method => method.type)).toEqual([SupportedAuthType.EMAIL, SupportedAuthType.SSH]);
});

test('uses only the matching maintainer and normalizes folded PGP fingerprints', async () => {
  const unrelated = 'mntner: OTHER-MNT\nauth: ssh-ed25519 AAAAC3NzaUNRELATED';
  const app = makeApp(async handle => {
    if (handle === `AS${ASN}`) return `${AUT_NUM} # owner, not a handle`;
    if (handle === 'FIXTURE-DN42') return CONTACT;
    return `${unrelated}\n\nmntner: fixture-mnt\nauth: PGP-fingerprint 0123 4567 89AB CDEF 0123\n  4567 89AB CDEF 0123 4567`;
  });
  const result = await queryAuthMethods(app, ASN);
  expect(result.unavailable).toBe(false);
  expect(result.availableAuthMethods.map(item => item.type)).toEqual([SupportedAuthType.EMAIL, SupportedAuthType.PGP_ASCII_ARMORED_CLEAR_SIGN]);
  expect(result.availableAuthMethods[1].data).toBe('0123456789abcdef0123456789abcdef01234567');
});

test('a complete result with no supported key still offers the registered email', async () => {
  const app = makeApp(async handle => {
    if (handle === `AS${ASN}`) return AUT_NUM;
    if (handle === 'FIXTURE-DN42') return CONTACT;
    return 'mntner: FIXTURE-MNT\nauth: MAIL-FROM fixture@example.test';
  });
  const result = await queryAuthMethods(app, ASN);
  expect(result.unavailable).toBe(false);
  expect(result.availableAuthMethods.map(item => item.type)).toEqual([SupportedAuthType.EMAIL]);
});

test('requires a matching root object and distinguishes a confirmed absence from an outage', async () => {
  const absent = await queryAuthMethods(makeApp(async () => NO_ENTRY), ASN);
  expect(absent).toEqual({ person: `AS${ASN}`, availableAuthMethods: [], unavailable: false });
  const wrongObject = await queryAuthMethods(makeApp(async () => MNTNER), ASN);
  expect(wrongObject).toEqual({ person: `AS${ASN}`, availableAuthMethods: [], unavailable: true });
});
