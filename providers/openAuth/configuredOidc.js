import * as oidc from 'openid-client';
import { NotAContainerError, pointerGet } from '@hyperjump/json-pointer';
import { createHash } from 'node:crypto';
import { inspectOidcResponse } from './oidcResponse.js';

export const providerIdPattern = /^[a-z0-9][a-z0-9-]{0,47}$/;
const allowedAlgorithms = new Set(['ES256', 'RS256']);
const tokenMethods = new Map([
  ['none', oidc.None],
  ['client_secret_basic', oidc.ClientSecretBasic],
  ['client_secret_post', oidc.ClientSecretPost],
]);

function httpsUrl(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error('Expected an HTTPS URL without credentials, query or fragment');
  }
  return url;
}

export function normalizeNetworkAsn(value) {
  if (typeof value === 'string' && /^(?:AS)?[0-9]{1,10}$/i.test(value.trim())) {
    value = Number(value.trim().replace(/^AS/i, ''));
  }
  if (!Number.isInteger(value) || value < 1 || value >= 4294967295) {
    throw new Error('Invalid ASN claim');
  }
  return value;
}

function validatePointers(paths) {
  if (!Array.isArray(paths) || !paths.length || paths.length > 8 || paths.some(path =>
    typeof path !== 'string' || path.length > 256 || !/^(?:\/(?:[^~/]|~[01])*)+$/.test(path) ||
    path.split('/').length > 17 || /\/(?:__proto__|constructor|prototype|-)(?:\/|$)/.test(path))) {
    throw new Error('Invalid OIDC claim pointers');
  }
}

function firstClaim(document, paths = []) {
  for (const path of paths) {
    try {
      const value = pointerGet(path, document);
      if (value !== undefined) return value;
    } catch (error) {
      if (!(error instanceof NotAContainerError) || pointerGet(error.location, document) !== undefined) throw error;
    }
  }
}

export function mapNetworkIdentity(idToken, userInfo, claims = {}) {
  const networkClaims = claims.source === 'userinfo' ? userInfo : idToken;
  const value = firstClaim(networkClaims, claims.asnPaths);
  const input = claims.asnPaths ? (Array.isArray(value) ? value : [value]) : [];
  if ((claims.asnPaths && !input.length) || input.length > 64 || (claims.asnItemPath && !Array.isArray(value))) {
    throw new Error('Missing or oversized ASN grant');
  }
  const asns = [...new Set(input.map(item => normalizeNetworkAsn(
    claims.asnItemPath ? pointerGet(claims.asnItemPath, item) : item,
  )))];
  const primary = firstClaim(networkClaims, claims.primaryAsnPaths);
  const primaryAsn = primary === undefined ? null : normalizeNetworkAsn(primary);
  if (primaryAsn !== null && !asns.includes(primaryAsn)) throw new Error('Primary ASN outside ASN grant');

  const profile = userInfo ?? idToken;
  const person = firstClaim(profile, claims.namePaths ?? ['/name', '/preferred_username']);
  const maintainer = firstClaim(networkClaims, claims.maintainerPaths);
  const username = firstClaim(profile, claims.usernamePaths ?? ['/preferred_username']);
  const email = firstClaim(profile, claims.emailPaths ?? ['/email']);
  const picture = firstClaim(profile, claims.avatarPaths);
  const avatarUrl = typeof picture === 'string' && picture.length <= 2048 ? httpsUrl(picture).href : undefined;
  return {
    asns,
    primaryAsn,
    person: typeof person === 'string' ? person.trim().slice(0, 120) : '',
    maintainer: typeof maintainer === 'string' ? maintainer.trim().slice(0, 120) : '',
    username: typeof username === 'string' ? username.trim().slice(0, 120) : '',
    email: profile.email_verified === true && typeof email === 'string' && email.length <= 254 ? email : '',
    avatarUrl,
    expiresAt: idToken.exp,
  };
}

function createProvider(settings, adapters) {
  const { id, display, issuer, redirectUri, clientId, clientSecret, trust = {}, claims = {}, endpoints } = settings;
  const issuerUrl = httpsUrl(issuer);
  const redirectUrl = httpsUrl(redirectUri);
  const method = settings.clientAuthMethod ?? 'client_secret_basic';
  const algorithm = settings.idTokenAlgorithm;
  const scopes = settings.scopes;
  if (!display || typeof display.name !== 'string' || !display.name.trim() || display.name.length > 80 ||
      (display.description !== undefined && (typeof display.description !== 'string' || display.description.length > 240)) ||
      (display.iconUrl !== undefined && !/^\/auth-icons\/[a-z0-9][a-z0-9-]*\.(?:svg|png|webp)$/.test(display.iconUrl)) ||
      (display.order !== undefined && !Number.isSafeInteger(display.order))) {
    throw new Error('Invalid OIDC provider display settings');
  }
  if (redirectUrl.pathname !== `/openAuth/${id}` || !clientId || typeof clientId !== 'string' ||
      !allowedAlgorithms.has(algorithm) || !tokenMethods.has(method) ||
      (method !== 'none' && (typeof clientSecret !== 'string' || !clientSecret)) ||
      (method === 'none' && clientSecret) || !Array.isArray(scopes) || !scopes.includes('openid') ||
      scopes.includes('offline_access') || scopes.some(scope => typeof scope !== 'string' || !/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(scope))) {
    throw new Error('Invalid OIDC client settings');
  }
  const mode = trust.mode ?? (trust.allowAsnAuthorization === true ? 'asn_grants' : 'identity_only');
  if (!['asn_grants', 'identity_only'].includes(mode) ||
      (claims.source !== undefined && !['id_token', 'userinfo'].includes(claims.source)) ||
      (mode === 'asn_grants' && !claims.asnPaths)) {
    throw new Error('Invalid OIDC trust or claim source');
  }
  for (const paths of [claims.asnPaths, claims.primaryAsnPaths, claims.maintainerPaths, claims.namePaths,
    claims.usernamePaths, claims.emailPaths, claims.avatarPaths,
    claims.asnItemPath === undefined ? undefined : [claims.asnItemPath]]) {
    if (paths !== undefined) validatePointers(paths);
  }
  const adapter = claims.adapterId === undefined ? undefined : adapters.get(claims.adapterId);
  if (claims.adapterId !== undefined && typeof adapter !== 'function') throw new Error('Unknown local claims adapter');
  const policy = {
    mode,
    allowedAsns: trust.allowedAsns?.map(normalizeNetworkAsn),
    deniedAsns: (trust.deniedAsns ?? []).map(normalizeNetworkAsn),
    ttl: trust.grantTtlSeconds ?? 900,
  };
  if (!Number.isSafeInteger(policy.ttl) || policy.ttl < 60 || policy.ttl > 3600) throw new Error('Invalid ASN grant TTL');
  const allowedOrigins = new Set([issuerUrl.origin]);
  for (const origin of settings.allowedEndpointOrigins ?? []) {
    if (httpsUrl(origin).origin !== origin) throw new Error('Invalid OIDC endpoint origin');
    allowedOrigins.add(origin);
  }
  const useUserInfo = claims.source === 'userinfo' || settings.userInfo === true;
  const scope = [...new Set(scopes)].join(' ');
  const fingerprint = createHash('sha256').update(JSON.stringify({
    issuer, redirectUri, clientId, clientSecret, method, scope, algorithm, claims, policy,
    endpoints, allowedOrigins: [...allowedOrigins], useUserInfo,
    allowUnadvertisedPkce: settings.allowUnadvertisedPkce === true,
  })).digest('hex');

  const metadata = {
    id,
    name: display.name,
    description: display.description,
    iconUrl: display.iconUrl,
    order: display.order ?? 100,
  };
  let pendingConfig;

  function validateEndpoint(value) {
    if (!allowedOrigins.has(httpsUrl(value).origin)) throw new Error('Unregistered OIDC endpoint origin');
  }

  async function transport(url, options) {
    validateEndpoint(url);
    return inspectOidcResponse(await fetch(url, { ...options, redirect: 'error' }));
  }

  async function discover() {
    const client = {
      redirect_uris: [redirectUri],
      id_token_signed_response_alg: algorithm,
      token_endpoint_auth_method: method,
    };
    const clientAuthentication = tokenMethods.get(method)(clientSecret);
    const configured = endpoints
      ? new oidc.Configuration({ ...endpoints, issuer }, clientId, client, clientAuthentication)
      : await oidc.discovery(issuerUrl, clientId, client, clientAuthentication, { timeout: 10, customFetch: transport });
    configured[oidc.customFetch] = transport;
    configured.timeout = 10;
    oidc.enableNonRepudiationChecks(configured);
    const server = configured.serverMetadata();
    const methods = server.code_challenge_methods_supported;
    if (server.issuer !== issuer || !server.response_types_supported?.includes('code') ||
        !(methods ? methods.includes('S256') : settings.allowUnadvertisedPkce === true) ||
        !server.id_token_signing_alg_values_supported?.includes(algorithm) ||
        !server.token_endpoint_auth_methods_supported?.includes(method)) {
      throw new Error('Incompatible OIDC metadata');
    }
    const urls = [server.authorization_endpoint, server.token_endpoint, server.jwks_uri];
    if (useUserInfo) urls.push(server.userinfo_endpoint);
    for (const url of urls) validateEndpoint(url);
    return configured;
  }

  return {
    id, issuer, redirectUri, origin: redirectUrl.origin, claims, policy, useUserInfo, fingerprint, metadata, scope,
    mapClaims(idToken, userInfo) {
      const documents = adapter ? adapter(structuredClone({ idToken, userInfo })) : { idToken, userInfo };
      return mapNetworkIdentity(documents.idToken, documents.userInfo, claims);
    },
    configuration() {
      pendingConfig ??= discover().catch(error => {
        pendingConfig = undefined;
        throw error;
      });
      return pendingConfig;
    },
  };
}

export function configuredOidcProviders(entries = [], adapters = new Map()) {
  const providers = new Map();
  const ids = new Set();
  if (!Array.isArray(entries)) throw new Error('auth.providers must be an array');
  for (const entry of entries) {
    if (!entry || typeof entry.id !== 'string' || !providerIdPattern.test(entry.id) || ids.has(entry.id) ||
        typeof entry.enabled !== 'boolean') {
      throw new Error('Invalid or duplicate configured OIDC provider ID');
    }
    ids.add(entry.id);
    if (entry.enabled) {
      try {
        providers.set(entry.id, createProvider(entry, adapters));
      } catch {
        throw new Error(`Invalid configuration for OIDC provider ${entry.id}`);
      }
    }
  }
  return providers;
}

export function validExternalGrant(app, externalOidc) {
  if (!externalOidc || !Number.isSafeInteger(externalOidc.expiresAt) ||
      externalOidc.expiresAt <= Math.floor(Date.now() / 1000)) return false;
  const provider = app.configuredOidcProviders.get(externalOidc.providerId);
  return Boolean(provider && provider.fingerprint === externalOidc.fingerprint);
}
