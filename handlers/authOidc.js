import * as oidc from 'openid-client';
import { createHash } from 'node:crypto';
import { makeResponse, RESPONSE_CODE } from '../common/packet.js';
import { registryContainsAsn } from '../auth/identityService.js';
import { establishBrowserSession } from '../auth/browserSession.js';
import { externalAuthorization } from '../auth/trustPolicy.js';

const FLOW_TTL = 600;
const handlePattern = /^[A-Za-z0-9_-]{43}$/;
const digest = value => createHash('sha256').update(value).digest('hex');
const key = (provider, stage, value) => `auth:oidc:${provider.id}:${stage}:${digest(value)}`;
const badRequest = c => makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

export function listProviders(c) {
  const providers = [...c.var.app.configuredOidcProviders.values()].map(provider => provider.metadata);
  providers.sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
  const nativeMethods = ['ssh', 'pgp'];
  if (c.var.app.settings.mailSettings.enableLoginByMail) nativeMethods.push('email');
  return makeResponse(c, RESPONSE_CODE.OK, { providers, nativeMethods });
}

export function oidcRoute(action) {
  return async c => {
    const provider = c.var.app.configuredOidcProviders.get(c.req.param('provider'));
    if (!provider) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
    if (c.req.header('Origin') !== provider.origin) return badRequest(c);
    try {
      return await action(c, provider);
    } catch {
      c.var.app.logger.getLogger('auth').warn(`OIDC ${action.name} failed for ${provider.id}.`);
      return makeResponse(c, action === startOidc ? RESPONSE_CODE.SERVICE_UNAVAILABLE : RESPONSE_CODE.BAD_REQUEST);
    }
  };
}

export async function startOidc(c, provider) {
  const configuration = await provider.configuration();
  const state = oidc.randomState();
  const nonce = oidc.randomNonce();
  const verifier = oidc.randomPKCECodeVerifier();
  const binding = oidc.randomState();
  const authorizationUrl = oidc.buildAuthorizationUrl(configuration, {
    redirect_uri: provider.redirectUri,
    scope: provider.scope,
    state,
    nonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
    code_challenge_method: 'S256',
  });
  const stored = await c.var.app.redis.setDataEx(key(provider, 'flow', state), {
    binding: digest(binding), nonce, verifier, fingerprint: provider.fingerprint,
  }, FLOW_TTL);
  if (!stored) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
  return makeResponse(c, RESPONSE_CODE.OK, { authorizationUrl: authorizationUrl.href, binding });
}

export async function completeOidc(c, provider) {
  const { query, binding } = c.var.body;
  if (typeof query !== 'string' || !query.startsWith('?') || query.length > 4096 ||
      typeof binding !== 'string' || !handlePattern.test(binding)) return badRequest(c);
  const callback = new URL(provider.redirectUri);
  callback.search = query;
  const params = callback.searchParams;
  if (new Set(params.keys()).size !== params.size) return badRequest(c);
  const state = params.get('state');
  const code = params.get('code');
  const error = params.get('error');
  const iss = params.get('iss');
  if (!state || !handlePattern.test(state) || Boolean(code) === Boolean(error) ||
      (params.has('code') && params.has('error')) || (params.has('iss') && iss !== provider.issuer)) return badRequest(c);

  const app = c.var.app;
  const flow = await app.redis.takeBoundAuthState(key(provider, 'flow', state), digest(binding));
  if (!flow || flow.fingerprint !== provider.fingerprint) return badRequest(c);
  const configuration = await provider.configuration();
  if (configuration.serverMetadata().authorization_response_iss_parameter_supported && iss !== provider.issuer) {
    return badRequest(c);
  }
  if (error) {
    return error === 'access_denied'
      ? makeResponse(c, RESPONSE_CODE.OK, { status: 'cancelled' })
      : badRequest(c);
  }

  const tokens = await oidc.authorizationCodeGrant(configuration, callback, {
    expectedState: state,
    expectedNonce: flow.nonce,
    pkceCodeVerifier: flow.verifier,
    idTokenExpected: true,
  });
  const idToken = tokens.claims();
  if (!idToken || typeof idToken.sub !== 'string' || !idToken.sub || idToken.sub.length > 255 ||
      !Number.isSafeInteger(idToken.exp) || !Number.isSafeInteger(idToken.iat)) return badRequest(c);
  const userInfo = provider.useUserInfo
    ? await oidc.fetchUserInfo(configuration, tokens.access_token, idToken.sub)
    : undefined;
  const mapped = provider.mapClaims(idToken, userInfo);
  mapped.expiresAt = idToken.exp;
  const authorization = externalAuthorization(provider, mapped);
  if (!authorization) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  const { asns, activeAsn, expiresAt } = authorization;
  if (activeAsn !== null) {
    const exists = await registryContainsAsn(app, activeAsn);
    if (exists === null) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    if (!exists) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  }
  const identity = {
    kind: 'oidc', issuer: idToken.iss, subject: idToken.sub,
    profile: {
      person: mapped.person || mapped.maintainer, username: mapped.username, email: mapped.email, avatarUrl: mapped.avatarUrl,
    },
  };
  const evidence = { type: 'oidc', providerId: provider.id, fingerprint: provider.fingerprint, expiresAt };
  if (!await establishBrowserSession(c, identity, evidence, asns, activeAsn)) {
    return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
  }
  return makeResponse(c, RESPONSE_CODE.OK, { status: 'signed_in' });
}
