import { timingSafeEqual } from 'node:crypto';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { contextVersion, establishSession, readSession, sessionKey, unixNow } from './identityService.js';

const cookieName = '__Host-peerhub-session';
const cookieOptions = { path: '/', secure: true, httpOnly: true, sameSite: 'Lax' };
const opaqueIdPattern = /^[A-Za-z0-9_-]{43}$/;

export const isBrowserOrigin = c => c.req.header('Origin') === c.var.app.browserAuth.origin;

export function browserSessionKey(c) {
  const id = getCookie(c, cookieName);
  return typeof id === 'string' && opaqueIdPattern.test(id) ? sessionKey(id) : null;
}

export function readBrowserSession(c) {
  const key = browserSessionKey(c);
  return key ? readSession(c.var.app, key) : null;
}

export async function establishBrowserSession(c, identity, evidence, asns, activeAsn) {
  const result = await establishSession(c.var.app, browserSessionKey(c), identity, evidence, asns, activeAsn);
  if (!result) return false;
  setCookie(c, cookieName, result.id, { ...cookieOptions, maxAge: result.maxAge });
  return true;
}

export function validCsrf(c, session) {
  const provided = c.req.header('X-PeerHub-CSRF');
  return isBrowserOrigin(c) && typeof provided === 'string' && opaqueIdPattern.test(provided) &&
    timingSafeEqual(Buffer.from(provided), Buffer.from(session.csrfToken));
}

export const matchesSessionVersion = (c, session) => c.req.header('X-PeerHub-Context') === contextVersion(session);

export function switchBrowserAsn(c, session, asn) {
  return c.var.app.redis.selectAuthSessionAsn(browserSessionKey(c), session.version, asn, unixNow());
}

export async function revokeBrowserSession(c) {
  const key = browserSessionKey(c);
  if (key) await c.var.app.redis.revokeAuthSession(key);
  deleteCookie(c, cookieName, cookieOptions);
}
