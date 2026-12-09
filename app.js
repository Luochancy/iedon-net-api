/*
*******************************************************************
app.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
/**
 * ===========================
 *        PEERHUB-API       
 *          Bootstrap         
 * ===========================
 */

import pkg from './package.json' with { type: "json" };
import localSettings from './config.js';

import { useLogger } from './providers/logger/logger.js';
import { useMail } from './providers/mail/mail.js';
import { useWhois } from './providers/whois/whois.js';
import { useFetch } from './providers/fetch/fetch.js'
import { useToken } from './providers/token/token.js';
import { useDbContext } from './db/dbContext.js';
import { useRedisContext } from './db/redisContext.js';
import { configuredOidcProviders } from './providers/openAuth/configuredOidc.js';
import { configureBrowserAuth, allowsLegacyBearer } from './auth/identityService.js';
import { useProbeServer } from './providers/probeServer/probeServer.js';

import { registerRoutes } from './routes.js';
import { requestMiddleware } from './request.js';
import { makeResponse, RESPONSE_CODE } from './common/packet.js';

import { Hono } from 'hono';

// Initialize app object
const app = {
  server: new Hono(),
  settings: localSettings,
  ready: false
};

// Initialize core middleware first so all routes (including /reserve/otp) receive security & CORS headers
requestMiddleware(app, app.settings.tokenSettings);
app.server.get('/reserve/otp', (c) => makeResponse(c, RESPONSE_CODE.OK, { otp: true }));
registerRoutes(app);

// Main async function to bootstrap the application
(async () => {
  try {
    // Initialize logger
    await useLogger(app, localSettings.loggerSettings);
    const appLogger = app.logger.getLogger('app');
    appLogger.info(`${pkg.name}/${pkg.version} started.`);
    app.browserAuth = configureBrowserAuth({
      browserOrigin: process.env.PEERHUB_BROWSER_ORIGIN,
      legacyBearerUntil: process.env.PEERHUB_LEGACY_BEARER_UNTIL,
      ...app.settings.auth,
    });
    app.configuredOidcProviders = configuredOidcProviders(
      app.settings.auth?.providers ?? app.settings.openAuthSettings?.oidcProviders,
      app.settings.auth?.claimsAdapters,
    );
    for (const provider of app.configuredOidcProviders.values()) {
      if (provider.origin !== app.browserAuth.origin) throw new Error(`Unexpected callback origin for ${provider.id}`);
    }
    const tokenSecret = app.settings.tokenSettings?.jwt?.secret;
    if (allowsLegacyBearer(app) && (typeof tokenSecret !== 'string' ||
        Buffer.byteLength(tokenSecret) < 32 || tokenSecret.startsWith('__DEMO'))) {
      throw new Error('Legacy Bearer support requires a production API signing secret of at least 32 bytes');
    }
    if (app.settings.mailSettings.enableLoginByMail) {
      const secret = app.settings.authHandler.stateSignSecret;
      if ((app.settings.mailSettings.provider || 'default') === 'default' || typeof secret !== 'string' ||
          Buffer.byteLength(secret) < 32 || secret.startsWith('__DEMO')) {
        throw new Error('Email OTP requires an SMTP provider and a production OTP secret of at least 32 bytes');
      }
    }

    // Initialize dependencies
    await Promise.all([
      useDbContext(app, app.settings.dbSettings),
      useRedisContext(app, app.settings.redisSettings),
      useMail(app, app.settings.mailSettings),
      useWhois(app, app.settings.whoisSettings),
      useFetch(app, app.settings.fetchSettings),
      ...(allowsLegacyBearer(app) ? [useToken(app, app.settings.tokenSettings)] : []),
    ]);
    if (allowsLegacyBearer(app) && !app.token) throw new Error('Legacy Bearer token provider unavailable');

    await useProbeServer(app, app.settings.probeServerSettings);

    app.ready = true;
  } catch (error) {
    console.error('Error during bootstrap: ', error);
    process.exit(1);
  }
})();

// Export module with server fetch method and other settings
const serverModule = {
  fetch: app.server.fetch,
  port: localSettings.listen.port,
  hostname: localSettings.listen.hostname,
};

// Add Unix socket path if applicable
if (localSettings.listen.type === 'unix') {
  serverModule.unix = localSettings.listen.path;
}

const isProduction = (process.env?.NODE_ENV || '').toLowerCase() === 'production';
serverModule.development = !isProduction;

export default serverModule;
