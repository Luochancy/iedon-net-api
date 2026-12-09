import {
  isBrowserOrigin, matchesSessionVersion, readBrowserSession,
  revokeBrowserSession, switchBrowserAsn, validCsrf,
} from '../auth/browserSession.js';
import { publicSession, registryContainsAsn } from '../auth/identityService.js';
import { makeResponse, RESPONSE_CODE } from '../common/packet.js';

export async function getSession(c) {
  return makeResponse(c, RESPONSE_CODE.OK, await publicSession(c.var.app, await readBrowserSession(c)));
}

export async function selectSessionAsn(c) {
  if (!isBrowserOrigin(c)) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  const session = await readBrowserSession(c);
  const { asn } = c.var.body;
  if (!session) return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);
  if (!validCsrf(c, session) || !session.asns.includes(asn)) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  if (!matchesSessionVersion(c, session)) return makeResponse(c, RESPONSE_CODE.CONFLICT);
  if (session.activeAsn === asn) return makeResponse(c, RESPONSE_CODE.OK, await publicSession(c.var.app, session));
  if (session.evidence.type === 'oidc') {
    const exists = await registryContainsAsn(c.var.app, asn);
    if (exists === null) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    if (!exists) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  }
  const next = await switchBrowserAsn(c, session, asn);
  if (!next) return makeResponse(c, RESPONSE_CODE.CONFLICT);
  return makeResponse(c, RESPONSE_CODE.OK, await publicSession(c.var.app, next));
}

export async function logout(c) {
  if (!isBrowserOrigin(c)) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  const session = await readBrowserSession(c);
  if (session && !validCsrf(c, session)) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  await revokeBrowserSession(c);
  return makeResponse(c, RESPONSE_CODE.OK, { authenticated: false });
}
