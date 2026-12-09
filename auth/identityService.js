import { createHash, randomBytes } from 'node:crypto';
import { normalizeNetworkAsn } from '../providers/openAuth/configuredOidc.js';

const IDLE_TTL = 15 * 60;
const SESSION_TTL = 8 * 60 * 60;
const STRONG_PROOF_TTL = 15 * 60;

export const newOpaqueId = () => randomBytes(32).toString('base64url');
export const unixNow = () => Math.floor(Date.now() / 1000);
export const sessionKey = id => `auth:session:${createHash('sha256').update(id).digest('hex')}`;

export function configureBrowserAuth(settings = {}) {
  const origin = new URL(settings.browserOrigin ?? 'https://dn42.luocynet.com');
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname);
  if ((!loopback || origin.protocol !== 'http:') && origin.protocol !== 'https:' ||
      origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) {
    throw new Error('auth.browserOrigin must be an HTTPS origin or a loopback HTTP origin');
  }
  const configuredCutoff = settings.legacyBearerUntil;
  const legacyBearerUntil = configuredCutoff ? Math.floor(Date.parse(configuredCutoff) / 1000) : 0;
  if (!Number.isSafeInteger(legacyBearerUntil)) throw new Error('Invalid auth.legacyBearerUntil');
  return { origin: origin.origin, legacyBearerUntil };
}

export const allowsLegacyBearer = app => app.browserAuth.legacyBearerUntil > unixNow();

export function validExternalEvidence(app, evidence) {
  const provider = app.configuredOidcProviders.get(evidence.providerId);
  return Boolean(provider && provider.fingerprint === evidence.fingerprint);
}

export async function readSession(app, key) {
  const session = await app.redis.readAuthSession(key, unixNow(), IDLE_TTL);
  if (session?.evidence.type === 'oidc' && !validExternalEvidence(app, session.evidence)) return null;
  return session;
}

export async function establishSession(app, previousKey, identity, evidence, asns, activeAsn) {
  const createdAt = unixNow();
  const expiresAt = Math.min(createdAt + SESSION_TTL, evidence.expiresAt ?? Infinity);
  if (expiresAt <= createdAt) return null;
  if (previousKey) await app.redis.revokeAuthSession(previousKey);
  const id = newOpaqueId();
  const session = {
    identity, evidence, asns, activeAsn, createdAt, expiresAt, version: 1,
    contextId: newOpaqueId(), csrfToken: newOpaqueId(),
  };
  const maxAge = expiresAt - createdAt;
  if (!await app.redis.setDataEx(sessionKey(id), session, Math.min(IDLE_TTL, maxAge))) return null;
  return { id, maxAge };
}

export const contextVersion = session => `${session.contextId}.${session.version}`;

export function hasAuthorizedActiveAsn(session) {
  return Array.isArray(session?.asns) && session.asns.includes(session.activeAsn) && Boolean(session.activeAsn);
}

export function hasStrongRegistryProof(session) {
  return Boolean(session && session.activeAsn && ['ssh', 'pgp'].includes(session.evidence.type) &&
    session.evidence.asn === session.activeAsn && unixNow() - session.createdAt < STRONG_PROOF_TTL);
}

export async function isOperatorSession(app, session) {
  if (!hasAuthorizedActiveAsn(session)) return false;
  const setting = await app.models.settings.findOne({ attributes: ['value'], where: { key: 'NET_ASN' } });
  const value = String(setting?.dataValues?.value ?? '').trim().replace(/^AS/i, '');
  return value === String(session.activeAsn);
}

export async function publicSession(app, session) {
  if (!session) return { authenticated: false };
  return {
    authenticated: true,
    profile: session.identity.profile,
    authorizedAsns: session.asns,
    activeAsn: session.activeAsn,
    capabilities: { admin: await isOperatorSession(app, session) },
    authContextVersion: contextVersion(session),
    csrfToken: session.csrfToken,
  };
}

export async function registryContainsAsn(app, asn) {
  const record = await app.whois.lookup(`AS${asn}`);
  if (typeof record !== 'string') return null;
  const registered = [...record.matchAll(/^aut-num:[ \t]*(AS[0-9]+)[ \t]*\r?$/gim)];
  return registered.length === 1 && normalizeNetworkAsn(registered[0][1]) === asn;
}
