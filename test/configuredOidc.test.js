import { afterEach, beforeAll, beforeEach, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { calculatePKCECodeChallenge } from 'openid-client';
import config from '../config.default.js';
import { configuredOidcProviders, mapNetworkIdentity } from '../providers/openAuth/configuredOidc.js';
import { configureBrowserAuth, hasStrongRegistryProof, sessionKey, unixNow } from '../auth/identityService.js';
import { inspectOidcResponse } from '../providers/openAuth/oidcResponse.js';
import { DefaultTokenProvider } from '../providers/token/defaultTokenProvider.js';
import { registerRoutes } from '../routes.js';
import { requestMiddleware } from '../request.js';

const origin = 'https://peerhub.example.test';
const issuer = 'https://id.example.test';
const kioubitIssuer = 'https://dn42.g-load.eu';
const asn = 4242420101;
const otherAsn = 4242420102;
const redirectUri = `${origin}/openAuth/lyraid`;
const kioubitRedirectUri = `${origin}/openAuth/kioubit`;
const originalFetch = globalThis.fetch;
let jwk;
let keys;
let app;
let upstream;
let consented;
let mailbox;

beforeAll(async () => {
  keys = await generateKeyPair('ES256');
  jwk = { ...await exportJWK(keys.publicKey), kid: 'test-key', alg: 'ES256' };
});

beforeEach(async () => {
  const entriesById = new Map(config.auth.providers.map(entry => [entry.id, entry]));
  const fixture = entriesById.get('lyraid');
  const providers = configuredOidcProviders([
    { ...fixture, enabled: true, clientId: 'example-client', clientSecret: 'fixture-secret', issuer, redirectUri },
    { ...entriesById.get('kioubit'), enabled: true, clientId: 'test-public-client', issuer: kioubitIssuer, redirectUri: kioubitRedirectUri },
    { ...fixture, id: 'second', enabled: false },
  ]);
  const entries = new Map();
  app = {
    ready: true,
    server: new Hono(),
    settings: { ...config, mailSettings: { ...config.mailSettings, enableLoginByMail: true } },
    browserAuth: configureBrowserAuth({ browserOrigin: origin }),
    logger: { getLogger: () => ({ warn() {}, error() {}, debug() {} }) },
    models: {
      settings: { findOne: async () => ({ dataValues: { value: String(asn) } }) },
      peerPreferences: { findOne: async () => null },
      bgpSessions: { findAll: async () => [] },
    },
    mail: { send: async (_to, _subject, html) => { mailbox = html; return true; } },
    configuredOidcProviders: providers,
    whois: { lookup: async query => query === 'FIXTURE-MNT'
      ? 'mntner: FIXTURE-MNT\nauth: MAIL-FROM fixture@example.test'
      : `aut-num: ${query}\ne-mail: fixture@example.test\nmnt-by: FIXTURE-MNT\n` },
    redis: {
      async setDataEx(key, data) { entries.set(key, data); return true; },
      async getData(key) { return entries.get(key) ?? null; },
      async readAuthSession(key, now) {
        const entry = entries.get(key);
        return entry?.expiresAt > now ? structuredClone(entry) : null;
      },
      async selectAuthSessionAsn(key, version, asn) {
        const session = entries.get(key);
        if (!session || session.version !== version || !session.asns.includes(asn)) return null;
        const next = { ...session, activeAsn: asn, version: version + 1 };
        entries.set(key, next);
        return next;
      },
      async revokeAuthSession(key) { return entries.delete(key); },
      async deleteData(key) { return entries.delete(key); },
      async incrWithExpire() { return 1; },
      async consumeAuthState(key, limit) {
        const entry = entries.get(key);
        if (!entry) return { status: 'missing' };
        entry.attempts = (entry.attempts || 0) + 1;
        return entry.attempts > limit ? { status: 'locked' } : { ...entry, status: 'ok' };
      },
      async takeBoundAuthState(key, binding) {
        const data = entries.get(key);
        if (data?.binding !== binding) return null;
        entries.delete(key);
        return data;
      },
    },
  };
  app.token = new DefaultTokenProvider(app, config.tokenSettings);
  requestMiddleware(app);
  registerRoutes(app);
  consented = [asn];
  mailbox = '';
  upstream = { tokenRequests: 0, nonce: '', challenge: '' };
  globalThis.fetch = async (address, init) => {
    const url = new URL(address);
    expect(url.origin).toBe(issuer);
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}/oauth2/authorize`,
        token_endpoint: `${issuer}/oauth2/token`,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        response_types_supported: ['code'],
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        token_endpoint_auth_methods_supported: ['client_secret_basic'],
        id_token_signing_alg_values_supported: ['ES256'],
      });
    }
    if (url.pathname === '/.well-known/jwks.json') return Response.json({ keys: [jwk] });
    if (url.pathname !== '/oauth2/token') throw new Error('Unexpected fixture endpoint');

    upstream.tokenRequests++;
    const authorization = new Headers(init.headers).get('authorization');
    expect(authorization.startsWith('Basic ')).toBe(true);
    expect(atob(authorization.slice(6)).split(':').map(decodeURIComponent)).toEqual(['example-client', 'fixture-secret']);
    const form = new URLSearchParams(init.body);
    expect(form.get('redirect_uri')).toBe(redirectUri);
    expect(await calculatePKCECodeChallenge(form.get('code_verifier'))).toBe(upstream.challenge);
    const token = await new SignJWT({
      nonce: upstream.nonce,
      asns: consented,
      primary_asn: asn,
      dn42: { active_mnt: 'EXAMPLE-MNT' },
      preferred_username: 'EXAMPLE-MNT',
    }).setProtectedHeader({ alg: 'ES256', kid: jwk.kid })
      .setIssuer(issuer).setSubject('example-subject').setAudience('example-client')
      .setIssuedAt().setExpirationTime('5m').sign(keys.privateKey);
    return Response.json({ token_type: 'Bearer', access_token: 'fixture-access-token', id_token: token });
  };
});

afterEach(() => { globalThis.fetch = originalFetch; });

function post(action, body = {}, from = origin, provider = 'lyraid') {
  return app.server.request(`/auth/oidc/${provider}/${action}`, {
    method: 'POST', headers: { Origin: from, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
}

async function start() {
  const response = await post('start');
  expect(response.status).toBe(200);
  const { data } = await response.json();
  const authorization = new URL(data.authorizationUrl).searchParams;
  expect(authorization.get('code_challenge_method')).toBe('S256');
  expect(authorization.get('scope')).toBe('openid profile dn42:asn');
  upstream.nonce = authorization.get('nonce');
  upstream.challenge = authorization.get('code_challenge');
  const query = `?${new URLSearchParams({ code: 'approved', state: authorization.get('state'), iss: issuer })}`;
  return { query, binding: data.binding };
}

function requireCookie(response) {
  const value = response.headers.getSetCookie().at(-1);
  expect(value).toContain('HttpOnly');
  expect(value).toContain('Secure');
  return value.split(';')[0];
}

async function currentSession(cookie) {
  const response = await app.server.request('/auth/session', { headers: { Cookie: cookie } });
  expect(response.status).toBe(200);
  return (await response.json()).data;
}

function sessionRequest(path, cookie, session, data) {
  return app.server.request(path, {
    headers: {
      Origin: origin, Cookie: cookie,
      'X-PeerHub-Context': session.authContextVersion, 'X-PeerHub-CSRF': session.csrfToken,
    },
    ...(data !== undefined ? { method: 'POST', body: JSON.stringify(data) } : {}),
  });
}

test('publishes enabled provider metadata without client settings', async () => {
  const response = await app.server.request('/auth/providers');
  expect(response.status).toBe(200);
  expect((await response.json()).data.providers).toEqual([
    { id: 'kioubit', name: 'Kioubit', iconUrl: '/auth-icons/kioubit.svg', order: 20 },
    { id: 'lyraid', name: 'LyraID', description: 'HatsNet · DN42', iconUrl: '/auth-icons/lyra.svg', order: 30 },
  ]);
});

test('Kioubit uses the granted ASN for peering and grants admin only to the operator ASN', async () => {
  const signing = await generateKeyPair('RS256');
  const publicKey = { ...await exportJWK(signing.publicKey), alg: 'RS256', kid: 'kioubit-test' };
  const fetchLyra = globalThis.fetch;
  let authorization;
  let grantedAsn = otherAsn;
  globalThis.fetch = async (address, init) => {
    const url = new URL(address);
    if (url.origin !== kioubitIssuer) return fetchLyra(address, init);
    if (url.pathname === '/.well-known/openid-configuration') return Response.json({
      issuer: kioubitIssuer,
      authorization_endpoint: `${kioubitIssuer}/oauth2/auth`,
      token_endpoint: `${kioubitIssuer}/oauth2/token`,
      jwks_uri: `${kioubitIssuer}/oauth2/jwks.json`,
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['plain', 'S256'],
      token_endpoint_auth_methods_supported: ['none'],
      id_token_signing_alg_values_supported: ['RS256'],
    });
    if (url.pathname === '/oauth2/jwks.json') return Response.json({ keys: [publicKey] });
    expect(url.pathname).toBe('/oauth2/token');
    const form = new URLSearchParams(init.body);
    expect(new Headers(init.headers).has('authorization')).toBe(false);
    expect(form.has('client_secret')).toBe(false);
    expect(form.get('client_id')).toBe('test-public-client');
    expect(form.get('redirect_uri')).toBe(kioubitRedirectUri);
    expect(await calculatePKCECodeChallenge(form.get('code_verifier'))).toBe(authorization.get('code_challenge'));
    const idToken = await new SignJWT({
      nonce: authorization.get('nonce'), dn42: { asn: `AS${grantedAsn}`, effective_mnt: 'TEST-MNT' },
    }).setProtectedHeader({ alg: 'RS256', kid: publicKey.kid })
      .setIssuer(kioubitIssuer).setSubject('kioubit-subject').setAudience('test-public-client')
      .setIssuedAt().setExpirationTime('5m').sign(signing.privateKey);
    return Response.json({ token_type: 'Bearer', access_token: 'kioubit-test-access-token', id_token: idToken });
  };

  async function startKioubit() {
    const response = await post('start', {}, origin, 'kioubit');
    expect(response.status).toBe(200);
    const { data } = await response.json();
    const authorizationUrl = new URL(data.authorizationUrl);
    expect(authorizationUrl.href.startsWith(`${kioubitIssuer}/oauth2/auth?`)).toBe(true);
    authorization = authorizationUrl.searchParams;
    expect(authorization.get('scope')).toBe('openid dn42');
    expect(authorization.get('code_challenge_method')).toBe('S256');
    const query = `?${new URLSearchParams({ code: 'kioubit-approved', state: authorization.get('state') })}`;
    return { query, binding: data.binding };
  }

  const lyraCallback = await start();
  const callback = await startKioubit();
  expect((await post('complete', callback)).status).toBe(400);
  const completion = await post('complete', callback, origin, 'kioubit');
  expect(completion.status).toBe(200);
  const cookie = requireCookie(completion);
  const peer = await currentSession(cookie);
  expect(peer).toMatchObject({ activeAsn: otherAsn, profile: { person: 'TEST-MNT' }, capabilities: { admin: false } });
  expect((await sessionRequest('/admin', cookie, peer, { action: 'enumSessions' })).status).toBe(403);

  const filters = [];
  app.models.bgpSessions = { findAll: async options => { filters.push(options.where); return []; } };
  expect((await sessionRequest('/session', cookie, peer, { action: 'enum' })).status).toBe(200);
  grantedAsn = asn;
  const operatorCookie = requireCookie(await post('complete', await startKioubit(), origin, 'kioubit'));
  const operator = await currentSession(operatorCookie);
  expect(operator).toMatchObject({ activeAsn: asn, capabilities: { admin: true } });
  expect((await sessionRequest('/admin', operatorCookie, operator, { action: 'enumSessions' })).status).toBe(200);
  expect(filters).toEqual([{ asn: otherAsn }, undefined]);
  expect((await sessionRequest('/settings', operatorCookie, operator, { action: 'password' })).status).toBe(403);

  app.models.settings.findOne = async () => ({ dataValues: { value: `AS${otherAsn}` } });
  expect((await currentSession(operatorCookie)).capabilities.admin).toBe(false);
  expect((await sessionRequest('/admin', operatorCookie, operator, { action: 'enumSessions' })).status).toBe(403);
  expect((await post('complete', lyraCallback)).status).toBe(200);
});

test('verifies an ES256 transaction once, grants operator access by ASN, and revokes it on logout', async () => {
  const callback = await start();
  const responses = await Promise.all([post('complete', callback), post('complete', callback)]);
  expect(responses.map(response => response.status).sort()).toEqual([200, 400]);
  expect(upstream.tokenRequests).toBe(1);
  const cookie = requireCookie(responses.find(response => response.ok));
  const session = await currentSession(cookie);
  expect(session).toMatchObject({ authenticated: true, activeAsn: asn, capabilities: { admin: true } });
  expect((await sessionRequest('/whois', cookie, session)).status).toBe(200);
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(200);
  expect((await sessionRequest('/settings', cookie, session, { action: 'password' })).status).toBe(403);
  expect((await app.server.request('/auth/logout', { method: 'POST', headers: { Cookie: cookie, Origin: origin }, body: '{}' })).status).toBe(403);
  expect((await sessionRequest('/auth/logout', cookie, session, {})).status).toBe(200);
  expect(await currentSession(cookie)).toEqual({ authenticated: false });
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(401);
});

test('rejects administrator requests with an expired session or an unauthorized Active ASN', async () => {
  const cookie = requireCookie(await post('complete', await start()));
  const session = await currentSession(cookie);
  const key = sessionKey(cookie.slice(cookie.indexOf('=') + 1));
  const stored = await app.redis.getData(key);

  await app.redis.setDataEx(key, { ...stored, asns: [otherAsn] });
  expect((await currentSession(cookie)).capabilities.admin).toBe(false);
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(403);
  expect((await sessionRequest('/whois', cookie, session)).status).toBe(403);

  await app.redis.setDataEx(key, { ...stored, expiresAt: unixNow() });
  expect(await currentSession(cookie)).toEqual({ authenticated: false });
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(401);
});

test('an unbound browser or wrong issuer does not consume the legitimate callback', async () => {
  expect((await post('start', {}, 'https://other.example.test')).status).toBe(400);
  const callback = await start();
  expect((await post('complete', { ...callback, binding: 'a'.repeat(43) })).status).toBe(400);
  const differentIssuer = new URLSearchParams(callback.query);
  differentIssuer.set('iss', 'https://other.example.test');
  expect((await post('complete', { ...callback, query: `?${differentIssuer}` })).status).toBe(400);
  expect((await post('complete', { ...callback, query: callback.query + '&iss=duplicate' })).status).toBe(400);
  expect(upstream.tokenRequests).toBe(0);
  expect((await post('complete', callback)).status).toBe(200);
});

test('an ID token with the wrong nonce is rejected without a session', async () => {
  const callback = await start();
  upstream.nonce = 'different-nonce';
  const response = await post('complete', callback);
  expect(response.status).toBe(400);
  expect((await response.json()).data).toBe('');
  expect((await post('complete', callback)).status).toBe(400);
});

test('selects only a consented ASN and rejects stale network requests after switching', async () => {
  consented = [asn, otherAsn];
  const callback = await start();
  const cookie = requireCookie(await post('complete', callback));
  const pending = await currentSession(cookie);
  expect(pending).toMatchObject({ activeAsn: null, authorizedAsns: consented, capabilities: { admin: false } });
  expect((await sessionRequest('/whois', cookie, pending)).status).toBe(403);
  expect((await sessionRequest('/auth/session/asn', cookie, pending, { asn: 4242429999 })).status).toBe(403);
  const selection = await sessionRequest('/auth/session/asn', cookie, pending, { asn: otherAsn });
  expect(selection.status).toBe(200);
  const active = (await selection.json()).data;
  expect(active).toMatchObject({ activeAsn: otherAsn, capabilities: { admin: false } });
  expect((await sessionRequest('/whois', cookie, pending)).status).toBe(409);
  expect((await sessionRequest('/whois', cookie, active)).status).toBe(200);
  expect((await sessionRequest('/auth/session/asn', cookie, pending, { asn })).status).toBe(409);
  const operator = await sessionRequest('/auth/session/asn', cookie, active, { asn });
  expect((await operator.json()).data).toMatchObject({ activeAsn: asn, capabilities: { admin: true } });
});

test('identity-only mode ignores an asserted ASN and denies network operations', async () => {
  const fixture = config.auth.providers.find(entry => entry.id === 'lyraid');
  app.configuredOidcProviders = configuredOidcProviders([
    { ...fixture, enabled: true, clientId: 'example-client', clientSecret: 'fixture-secret', issuer, redirectUri,
      claims: {}, trust: { mode: 'identity_only' } },
  ]);
  const cookie = requireCookie(await post('complete', await start()));
  const session = await currentSession(cookie);
  expect(session).toMatchObject({ authenticated: true, activeAsn: null, authorizedAsns: [], capabilities: { admin: false } });
  expect((await sessionRequest('/whois', cookie, session)).status).toBe(403);
  expect((await sessionRequest('/auth/session/asn', cookie, session, { asn })).status).toBe(403);
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(403);
});

test('native OTP masks delivery info and issues one session with operator access for NET_ASN', async () => {
  expect((await app.server.request('/reserve/otp')).status).toBe(401);
  const native = (stage, data) => app.server.request(`/auth/native/${stage}`, {
    method: 'POST', headers: { Origin: origin }, body: JSON.stringify(data),
  });
  const methods = (await (await native('query', { asn })).json()).data;
  const email = methods.availableAuthMethods.find(method => method.type === 2);
  expect(email.data).toBe('f***@example.test');
  const challenge = (await (await native('request', { authState: methods.authState, authMethod: email.id })).json()).data;
  const code = mailbox.match(/[A-Z0-9]{4} [A-Z0-9]{4}/)?.[0];
  expect(code).toBeDefined();
  const input = { authState: challenge.authState, data: code };
  const responses = await Promise.all([native('challenge', input), native('challenge', input)]);
  expect(responses.map(response => response.status).sort()).toEqual([200, 400]);
  const cookie = requireCookie(responses.find(response => response.ok));
  const session = await currentSession(cookie);
  expect(session).toMatchObject({ authenticated: true, activeAsn: asn, capabilities: { admin: true } });
  expect((await sessionRequest('/reserve/otp', cookie, session)).status).toBe(404);
  expect((await sessionRequest('/admin', cookie, session, { action: 'enumSessions' })).status).toBe(200);
  expect((await sessionRequest('/settings', cookie, session, { action: 'password' })).status).toBe(403);
  expect((await app.server.request('/auth', { method: 'POST', body: '{"action":"open","type":"oidc"}' })).status).toBe(404);
});

test('native discovery returns a retryable error when the maintainer response is unavailable', async () => {
  let maintainerLookups = 0;
  app.whois.lookup = async handle => {
    if (handle === `AS${asn}`) return `aut-num: ${handle}\ne-mail: fixture@example.test\nmnt-by: FIXTURE-MNT`;
    expect(handle).toBe('FIXTURE-MNT');
    maintainerLookups++;
    return null;
  };
  const response = await app.server.request('/auth/native/query', {
    method: 'POST', headers: { Origin: origin }, body: JSON.stringify({ asn }),
  });
  expect(response.status).toBe(503);
  expect(maintainerLookups).toBe(2);
  expect((await response.json()).data).toBe('');
});

test('rejects duplicate security claims in protocol responses', async () => {
  const response = new Response('{"issuer":"one","issuer":"two"}', {
    headers: { 'content-type': 'application/json' },
  });
  await expect(inspectOidcResponse(response)).rejects.toThrow('Duplicate');
});

test('keeps fresh Registry key proof available for sensitive operations', () => {
  const session = { activeAsn: asn, createdAt: unixNow(), evidence: { type: 'ssh', asn } };
  expect(hasStrongRegistryProof(session)).toBe(true);
  expect(hasStrongRegistryProof({ ...session, evidence: { type: 'e-mail', asn } })).toBe(false);
  expect(hasStrongRegistryProof({ ...session, activeAsn: otherAsn })).toBe(false);
  expect(hasStrongRegistryProof({ ...session, createdAt: unixNow() - 901 })).toBe(false);
});

test('supports explicit protocol endpoints and rejects undeclared endpoint origins', async () => {
  const fixture = config.auth.providers.find(entry => entry.id === 'lyraid');
  const metadata = {
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    token_endpoint: `${issuer}/oauth2/token`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ['code'],
    token_endpoint_auth_methods_supported: ['client_secret_basic'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
  };
  const entry = { ...fixture, enabled: true, issuer, redirectUri, clientId: 'fixture', clientSecret: 'secret' };
  const manual = configuredOidcProviders([{ ...entry, endpoints: metadata }]).get('lyraid');
  expect((await manual.configuration()).serverMetadata().jwks_uri).toBe(metadata.jwks_uri);
  const mismatched = configuredOidcProviders([
    { ...entry, endpoints: { ...metadata, jwks_uri: 'https://unregistered.example.test/keys' } },
  ]).get('lyraid');
  await expect(mismatched.configuration()).rejects.toThrow('Unregistered OIDC endpoint origin');
});

test('handles missing candidate paths and rejects invalid or empty authorization claims', () => {
  const claims = { source: 'id_token', asnPaths: ['/absent/asns', '/dn42/asn'] };
  expect(mapNetworkIdentity({ dn42: { asn: `AS${asn}` } }, undefined, claims).asns).toEqual([asn]);
  expect(() => mapNetworkIdentity({ dn42: { asn: [] } }, undefined, claims)).toThrow();
  expect(() => mapNetworkIdentity({ dn42: { asn: true } }, undefined, claims)).toThrow();
});
