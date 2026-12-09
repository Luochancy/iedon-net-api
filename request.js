/*
*******************************************************************
request.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { makeResponse, RESPONSE_CODE } from "./common/packet.js";
import { nullOrEmpty } from "./common/helper.js";
import { normalizeNetworkAsn, validExternalGrant } from './providers/openAuth/configuredOidc.js';
import {
  browserSessionKey, isBrowserOrigin, matchesSessionVersion, readBrowserSession, validCsrf,
} from './auth/browserSession.js';
import { allowsLegacyBearer } from './auth/identityService.js';

export function requestMiddleware(app) {
  app.server.use(async (c, next) => {
    c.set("app", app);

    setSecurityHeaders(c);
    setCustomHeaders(c, app.settings.corsHeaders);
    setCustomHeaders(c, app.settings.customHeaders);

    if (!app.ready) {
      return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    }

    c.header('Vary', 'Origin', { append: true });
    if (isBrowserOrigin(c)) {
      c.header('Access-Control-Allow-Origin', app.browserAuth.origin);
      c.header('Access-Control-Allow-Credentials', 'true');
      c.header('Access-Control-Allow-Headers',
        'X-PeerAPI-Version, Content-Type, Authorization, X-PeerHub-CSRF, X-PeerHub-Context');
    }

    if (c.req.method === "OPTIONS") {
      return handlePreflightRequest(c, app.settings.preflightHeaders);
    }

    if (c.req.method === "GET" && isOtpReserveUrl(c.req.path, c.req.url)) {
      return makeResponse(c, RESPONSE_CODE.OK, { otp: true });
    }

    if (c.req.method === "POST") {
      if (
        Number(c.req.header("Content-Length")) > 10485760 &&
        !c.req.path.startsWith("/agent/") // Do not limit body size for agent requests, since it sends metrics
      ) {
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }

      try {
        c.set("body", (await c.req.json()) || {});
      } catch {
        // Bad request body / io error
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }
    }

    if (isPublicUrl(c.req.path, c.req.url)) {
      try {
        await next();
      } catch (error) {
        app.logger.getLogger("app").error(error);
        return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
      }
      return;
    }

    try {
      if (browserSessionKey(c)) {
        const session = await readBrowserSession(c);
        if (!session) return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);
        if (!matchesSessionVersion(c, session)) return makeResponse(c, RESPONSE_CODE.CONFLICT);
        if (!['GET', 'HEAD'].includes(c.req.method) && !validCsrf(c, session)) {
          return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
        }
        if (!session.activeAsn) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
        c.set('authSession', session);
        c.set('state', { asn: String(session.activeAsn), person: session.identity.profile.person });
        return await next();
      }
      if (!allowsLegacyBearer(app)) return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);
      const state = await verifyAndGetState(app, c);
      if (!state) {
        return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);
      }

      c.set("state", state);

      await next();
    } catch (error) {
      app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
  });
}

function setSecurityHeaders(c) {
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "X-Download-Options": "noopen",
    "X-Frame-Options": "SAMEORIGIN",
    "X-XSS-Protection": "1; mode=block",
    Pragma: "no-cache",
    "Cache-Control": "no-store, no-cache",
  };
  Object.entries(headers).forEach(([key, value]) => c.header(key, value));
}

function setCustomHeaders(c, customHeaders) {
  Object.entries(customHeaders).forEach(([key, value]) => c.header(key, value));
}

function handlePreflightRequest(c, preflightHeaders) {
  setCustomHeaders(c, preflightHeaders);
  c.status(204);
  return c.text("");
}

function getRequestPath(path, url) {
  try {
    return new URL(url).pathname;
  } catch {
    return path || "";
  }
}

function normalizePath(path) {
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

function isOtpReserveUrl(path, url) {
  const normalizedPath = normalizePath(getRequestPath(path, url));

  return normalizedPath === "/reserve/otp";
}

function isPublicUrl(path, url) {
  const normalizedPath = normalizePath(getRequestPath(path, url));

  // Agent requests will be verified in agentHandler seperately
  // Metric endpoint is public but access is restricted by Basic Auth in metricsHandler, separately
  return (
    normalizedPath === "/auth" ||
    ["/auth/providers", "/auth/session", "/auth/session/asn", "/auth/logout"].includes(normalizedPath) ||
    /^\/auth\/native\/(?:query|request|challenge)$/.test(normalizedPath) ||
    /^\/auth\/oidc\/[a-z0-9-]+\/(?:start|complete)$/.test(normalizedPath) ||
    isOtpReserveUrl(path, url) ||
    normalizedPath.startsWith("/agent/") ||
    normalizedPath.startsWith("/list/") ||
    normalizedPath === "/metrics" ||
    normalizedPath === "/lg/protocols"
  );
}

async function verifyAndGetState(app, c) {
  const header = c.req.header("Authorization");
  if (!header) return null;

  const token = /^Bearer ([A-Za-z0-9._-]+)$/i.exec(header)?.[1];
  if (!token) return null;

  const state = await app.token.verify(token);
  if (!state || nullOrEmpty(state.asn)) {
    return null;
  }
  if (Object.hasOwn(state, 'externalOidc') && !validExternalGrant(app, state.externalOidc)) {
    return null;
  }
  try {
    return { ...state, asn: String(normalizeNetworkAsn(state.asn)) };
  } catch {
    return null;
  }
}
