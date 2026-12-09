<!--
*******************************************************************
README.md

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
-->
# LuocyNet PeerHub API

This is the API server for auto-peering on DN42. Based on `Hono.js`.

## Structures

- **```app.js```**: Entry point
- **```routes.js```**: Define routes here
- **```./handlers``**: Handlers for each defined route in `routes.js`
- **```providers```**: Extendable basic components
- **```db```**: Sequelize Models and database context
- **```common```**: shared functions

## Install

```bash
bun install
cp ./config.default.js ./config.js
```

## Run dev

```bash
bun run dev # Using bun
```

## Run prod

```bash
bun run prod
```

## Browser sign-in and deployment

Deploy the API and Frontend V2 together. Set `PEERHUB_BROWSER_ORIGIN` to the exact HTTPS frontend origin. A same-origin `/api` reverse proxy is the preferred layout. Build the frontend with `VITE_API_PREFIX=/api` and strip `/api` when forwarding to PeerHub. An HTTPS API on a different subdomain of the same site also works when CORS forwards the configured browser origin and allows credentials. The default LuocyNet deployment uses `dn42.luocynet.com` and `api-dn42.luocynet.com`.

Upgrade an existing `config.js` by copying in the `auth` block from `config.default.js` and merging the deployed provider entries into `auth.providers`. The previous `openAuthSettings.oidcProviders` array remains a configuration alias for deployments without `auth.providers`. All provider callbacks use `/openAuth/<id>` on the frontend. The V2 frontend reads `GET /auth/providers`, and one client registration per callback is sufficient. Existing PeerHub browser logins need to sign in again after the upgrade.

Redis stores login transactions and revocable browser sessions. The browser uses a secure HttpOnly cookie, a CSRF header for writes, and a session context header to identify the selected ASN. The API grants administrator access when a valid session selects an authorized ASN that matches `NET_ASN`. The same rule applies to Registry keys, email OTP, and OIDC providers that grant ASN access. Changing a local ASN password requires fresh Registry SSH or PGP proof. Email OTP requires SMTP and a random secret of at least 32 bytes in `authHandler.stateSignSecret` (`PEERHUB_OTP_SECRET` in the default config). Redis 6 or newer is required.

For legacy API consumers, `PEERHUB_LEGACY_BEARER_UNTIL` can temporarily enable the native `/auth` API and `/token` until an explicit UTC timestamp. Set `PEERHUB_LEGACY_JWT_SECRET` or keep the deployed production `tokenSettings.jwt.secret`. Legacy Bearer sessions can manage their own ASN but have no administrator or password-management privileges. The former external `action: open` and frontend query-string callback are retired.

### Provider configuration

The `auth.providers` list has independent display, issuer, client, Claims and trust settings. The approved signing algorithm and client authentication method are configured per client. The default trust mode `identity_only` permits an ordinary identity session and leaves ASN access empty. Use `trust.mode: 'asn_grants'` only for an operator that vouches for Registry authorization. The `allowedAsns` and `deniedAsns` options can restrict the grant, and PeerHub verifies the selected ASN against WHOIS.

OIDC Discovery is the default. An explicit `endpoints` object can supply the issuer metadata fields `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `response_types_supported`, `token_endpoint_auth_methods_supported`, `code_challenge_methods_supported` and `id_token_signing_alg_values_supported`. Add `userinfo_endpoint` when UserInfo is enabled. Extra HTTPS origins must be listed in `allowedEndpointOrigins`. Deployment egress must enforce the allowed destination IPs and trusted CAs, especially for internal DN42 issuers. TLS and the pinned issuer remain required.

Claims use bounded JSON Pointer candidates such as `claims.asnPaths: ['/dn42/asn']`. Set `claims.source` to `userinfo` when the ASN grant is provided there. An optional `claims.asnItemPath` extracts an ASN field from every item of an array. For specialized structures, trusted deployment code can register a synchronous adapter in `auth.claimsAdapters`, a `Map` keyed by `claims.adapterId`. It transforms copies of the already verified `{idToken, userInfo}` documents before the normal Claims mapping and trust checks. Provider selection and grant expiry use the original verified result.

### iEdon sign-in

Register `https://dn42.luocynet.com/openAuth/iedon` (or the equivalent frontend origin) in the iEdon client portal. The default entry uses `https://auth.iedon.net`, confidential client authentication with `client_secret_post`, RS256, and the `openid profile dn42` scopes. Set `IEDON_OIDC_ENABLED=true`, `IEDON_OIDC_CLIENT_ID`, and `IEDON_OIDC_CLIENT_SECRET`. Set `IEDON_OIDC_REDIRECT_URI` for a custom frontend origin and `IEDON_OIDC_ID_TOKEN_ALGORITHM=ES256` if the registered client uses ES256. Update the redirect registered for the existing client before shutting down the old frontend. [iEdon OIDC service](https://iedon.net/post/27)

### LyraID sign-in

The example registration uses the [Lyra Developer Portal](https://id42.hatsnet.work/developers/clients/new) and the [Lyra OIDC guide](https://id42.hatsnet.work/docs/apps).

| Developer Portal field | Value |
| --- | --- |
| App name | `PeerHub` |
| Protocol | OpenID Connect |
| Client type | Confidential |
| Redirect URI | `https://dn42.luocynet.com/openAuth/lyraid` for the default frontend. For another deployment, enter its HTTPS frontend origin followed by `/openAuth/lyraid`. |
| Scopes | `openid`, `profile`, `dn42:asn` |
| Token endpoint authentication | `client_secret_basic` |
| Signing algorithm | Default `ES256` profile |
| PKCE | `S256` |

Use the portal on the same Lyra issuer that PeerHub will use. The public issuer is `https://id42.hatsnet.work`. If the browser and the API both use the DN42 issuer `https://id.hat.dn42`, configure its issuer and install the appropriate root CA. Keep the default pairwise subject mode. No logout callback is required for this integration.

1. Merge the `lyraid` entry from `config.default.js` into `auth.providers` in your active `config.js`.
2. Give the API process `LYRA_OIDC_CLIENT_ID` and `LYRA_OIDC_CLIENT_SECRET` from the portal. Set `LYRA_OIDC_REDIRECT_URI` to the same exact frontend callback and `LYRA_OIDC_ENABLED=true`. For a DN42-only deployment set `LYRA_OIDC_ISSUER=https://id.hat.dn42`. Set these in the service environment or container environment. Keep the secret server-side.
3. Deploy the updated API and Frontend V2. Make sure the frontend host serves the SPA for `/openAuth/lyraid`. Restart or recreate the API service after configuration changes. Check `GET /auth/providers` for `lyraid`, then use the new button and share at least one ASN in Lyra. If more than one ASN is shared, PeerHub asks which ASN to manage in this login.

PeerHub uses the signed `asns` claim and checks Registry membership for the selected ASN. `primary_asn` only suggests a selection. The configured provider grants normal peering access for the selected ASN and its grant is capped at 15 minutes or the ID token expiry, whichever comes first. The generic provider configuration supports additional instances with independent trust, display metadata, client settings and claim paths. `display.iconUrl` can reference a static asset served by the frontend under `/auth-icons/`.

Each additional OIDC provider needs a unique `id` and its own registered frontend callback at `/openAuth/<id>`. For a provider that returns a single ASN in `dn42.asn`, use `claims.asnPaths: ['/dn42/asn']`. Keep credentials in the API service environment. Exclude `/openAuth/<id>` callback query strings from frontend access logs where the hosting platform supports log filtering.

### Migrating Kioubit to OIDC

Register PeerHub in [Kioubit OAuth Client Management](https://dn42.g-load.eu/auth/oauth/). The API uses [Kioubit Discovery](https://dn42.g-load.eu/.well-known/openid-configuration) and its RS256 signing keys. The [public integration example](https://github.com/oscrx/dn42-operator/blob/main/deploy/autopeer-config.example.yaml#L47-L61) identifies `dn42.asn` and `dn42.effective_mnt` in the ID token.

| Client setting | Value |
| --- | --- |
| Name | `PeerHub` |
| Client type | `Public - PKCE Required (none)` |
| Redirect URI | `https://dn42.luocynet.com/openAuth/kioubit`, or your deployed frontend HTTPS origin followed by `/openAuth/kioubit` |
| Grant type / response type | `authorization_code` / `code` |
| Scopes | `openid`, `dn42` |

1. In the deployed API `config.js`, replace the legacy `openAuthSettings.kioubit` block with the new `kioubit` entry from `config.default.js` under `auth.providers`. To preserve deployment-specific ASN blocks, copy the old `notAllowed` values to `trust.deniedAsns`.
2. Set `KIOUBIT_OIDC_CLIENT_ID` to the ID from the portal and `KIOUBIT_OIDC_ENABLED=true` in the API service environment. Set `KIOUBIT_OIDC_REDIRECT_URI` if the frontend uses a different host. The public client has no client secret.
3. Deploy the API and Frontend V2 and confirm that `GET /auth/providers` lists `kioubit`. Validate a real sign-in before announcing the new entry. The old signed callback and its PEM can be removed from the deployed files. Users who are partway through the old login should start a new sign-in.
