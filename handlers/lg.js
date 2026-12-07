/*
*******************************************************************
handlers/lg.js

Copyright (C) 2026 Luochancy

Licensed under the GNU General Public License v3.0.
See LICENSE in the project root.
*******************************************************************
*/
import { makeResponse, RESPONSE_CODE } from "../common/packet.js";
import { getRouterCbParams } from "./services/peeringService.js";
import net from "net";

// ── Rate limiting (per-ASN, in-memory sliding window) ──
const RATE_LIMIT_MAX = 8;
const RATE_LIMIT_WINDOW_MS = 60_000;
const rateLimitMap = new Map(); // asn -> number[] (timestamps)

const PING_FETCH_TIMEOUT_MS = 15_000;
const TRACEROUTE_FETCH_TIMEOUT_MS = 65_000;

function checkRateLimit(asn) {
  const now = Date.now();
  const key = String(asn).replace(/^AS/i, "").trim();
  // Prune stale keys periodically if map grows large
  if (rateLimitMap.size > 1000) {
    for (const [k, ts] of rateLimitMap.entries()) {
      if (ts.length === 0 || ts[ts.length - 1] <= now - RATE_LIMIT_WINDOW_MS) {
        rateLimitMap.delete(k);
      }
    }
  }
  let timestamps = rateLimitMap.get(key);
  if (!timestamps) {
    timestamps = [];
    rateLimitMap.set(key, timestamps);
  }
  // Remove expired entries
  while (timestamps.length > 0 && timestamps[0] <= now - RATE_LIMIT_WINDOW_MS) {
    timestamps.shift();
  }
  if (timestamps.length >= RATE_LIMIT_MAX) {
    return { limited: true, retryAfter: Math.ceil((timestamps[0] + RATE_LIMIT_WINDOW_MS - now) / 1000) };
  }
  timestamps.push(now);
  return { limited: false };
}

// ── DN42 address validation ──
// IPv4: 172.20.0.0/14 (172.20.0.0 - 172.23.255.255)
// IPv6: fd00::/8
function isDn42Address(target) {
  if (net.isIPv4(target)) {
    const parts = target.split(".").map(Number);
    return parts[0] === 172 && parts[1] >= 20 && parts[1] <= 23;
  }
  if (net.isIPv6(target)) {
    // Normalize: first hextet determines fd00::/8
    const normalized = target.toLowerCase().replace(/^::/, "0::");
    const firstHextet = normalized.split(":")[0].padStart(4, "0");
    return firstHextet.startsWith("fd");
  }
  return false;
}

// GET /lg/protocols — public, aggregate from all public routers
async function listProtocols(c) {
  let routers;
  try {
    routers = await c.var.app.models.routers.findAll({
      attributes: ["uuid", "name", "callback_url"],
      where: { public: true },
    });
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }

  if (!routers || routers.length === 0) {
    return makeResponse(c, RESPONSE_CODE.OK, { routers: [] });
  }

  const results = await Promise.allSettled(
    routers.map(async (router) => {
      const routerUuid = router.dataValues.uuid;
      const routerName = router.dataValues.name;
      const callbackUrl = router.dataValues.callback_url;

      try {
        const response = await c.var.app.fetch.get(
          `${callbackUrl}/lg/protocols`,
          "json"
        );
        if (response && response.status === 200 && response.data) {
          const rawData = response.data.data || response.data;
          const protocols = Array.isArray(rawData) ? rawData : (rawData?.protocols || []);
          return { routerUuid, routerName, protocols };
        }
        return { routerUuid, routerName, protocols: [] };
      } catch (error) {
        c.var.app.logger
          .getLogger("fetch")
          .error(`Failed to fetch /lg/protocols from router ${routerUuid}: ${error}`);
        return { routerUuid, routerName, protocols: [] };
      }
    })
  );

  const routerResults = results.map((r) =>
    r.status === "fulfilled"
      ? r.value
      : { routerUuid: "", routerName: "", protocols: [] }
  );

  return makeResponse(c, RESPONSE_CODE.OK, { routers: routerResults });
}

async function ensurePublicRouter(c, routerUuid) {
  return await c.var.app.models.routers.findOne({
    attributes: ["uuid"],
    where: { uuid: routerUuid, public: true },
  });
}

async function fetchProtocolDetailFromRouter(c, routerUuid, name) {
  const [url, agentSecret] = await getRouterCbParams(c, routerUuid);
  if (!url || !agentSecret) return { unavailable: true, data: null };

  const response = await c.var.app.fetch.get(
    `${url}/lg/protocols/${encodeURIComponent(name)}`,
    "json"
  );
  if (!response || response.status !== 200 || !response.data) {
    c.var.app.logger
      .getLogger("fetch")
      .error(
        `Failed to fetch /lg/protocols/${name} from router ${routerUuid}: ${
          response ? `HTTP ${response.status}` : "Null response"
        }`
      );
    return { unavailable: false, data: null };
  }

  return { unavailable: false, data: response.data.data || response.data };
}

// GET /lg/protocols/:name[?router=<uuid>] — authenticated, any logged-in user
async function getProtocolDetail(c) {
  const name = c.req.param("name");
  if (!name) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const state = c.var.state;
  if (!state) return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);

  const requestedRouter = c.req.query("router");

  if (requestedRouter) {
    try {
      const router = await ensurePublicRouter(c, requestedRouter);
      if (!router) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

      const result = await fetchProtocolDetailFromRouter(c, requestedRouter, name);
      if (result.unavailable) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
      if (!result.data) return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
      return makeResponse(c, RESPONSE_CODE.OK, result.data);
    } catch (error) {
      c.var.app.logger
        .getLogger("fetch")
        .error(`Failed to fetch /lg/protocols/${name} from router ${requestedRouter}: ${error}`);
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    }
  }

  let session;
  try {
    // Support both raw interface names and BIRD protocol names like DN42_<asn>_<iface>[_v4|_v6]
    const lookupIfaces = [name];
    const birdNameMatch = name.match(/^DN42_(\d+)_(.+?)(?:_v[46])?$/);
    if (birdNameMatch) {
      lookupIfaces.push(birdNameMatch[2]);
    }
    for (const ifaceCandidate of lookupIfaces) {
      session = await c.var.app.models.bgpSessions.findOne({
        attributes: ["router", "interface"],
        where: birdNameMatch && ifaceCandidate !== name
          ? { asn: Number(birdNameMatch[1]), interface: ifaceCandidate }
          : { interface: ifaceCandidate },
      });
      if (session) break;
    }
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }

  if (!session) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  const routerUuid = session.dataValues.router;
  const publicRouter = await ensurePublicRouter(c, routerUuid);
  if (!publicRouter) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  try {
    const result = await fetchProtocolDetailFromRouter(c, routerUuid, name);
    if (result.unavailable) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    if (!result.data) return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    return makeResponse(c, RESPONSE_CODE.OK, result.data);
  } catch (error) {
    c.var.app.logger
      .getLogger("fetch")
      .error(`Failed to fetch /lg/protocols/${name} from router ${routerUuid}: ${error}`);
    return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
  }
}

// GET /lg/routes/:prefix[?router=<uuid>] — authenticated
async function getRoutes(c, prefix) {
  if (!prefix) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const userAsn = Number(c.var.state.asn);

  // If router specified, verify router is public (or user has a session on it)
  const requestedRouter = c.req.query("router");
  if (requestedRouter) {
    try {
      const publicRouter = await ensurePublicRouter(c, requestedRouter);
      if (!publicRouter) {
        const session = await c.var.app.models.bgpSessions.findOne({
          attributes: ["router"],
          where: { asn: userAsn, router: requestedRouter },
        });
        if (!session) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
      }
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    const [url, agentSecret] = await getRouterCbParams(c, requestedRouter);
    if (!url || !agentSecret) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/routes/${encodeURIComponent(prefix)}`,
        "json"
      );
      if (response && response.status === 200 && response.data) {
        const data = response.data.data || response.data;
        return makeResponse(c, RESPONSE_CODE.OK, data);
      }
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    } catch (error) {
      c.var.app.logger.getLogger("fetch")
        .error(`Failed to fetch /lg/routes/${prefix} from router ${requestedRouter}: ${error}`);
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    }
  }

  // No router specified — try all user routers, then fall back to public
  let sessions;
  try {
    sessions = await c.var.app.models.bgpSessions.findAll({
      attributes: ["asn", "router", "interface"],
      where: { asn: userAsn },
    });
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }

  if (!sessions || sessions.length === 0) {
    // No sessions for this ASN — fall back to all public routers
    let publicRouters;
    try {
      publicRouters = await c.var.app.models.routers.findAll({
        attributes: ["uuid"],
        where: { public: true },
      });
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    if (!publicRouters || publicRouters.length === 0) {
      return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
    }
    // Collect all valid router UUIDs
    for (const r of publicRouters) {
      const [url, agentSecret] = await getRouterCbParams(c, r.dataValues.uuid);
      if (!url || !agentSecret) continue;
      try {
        const response = await c.var.app.fetch.get(
          `${url}/lg/routes/${encodeURIComponent(prefix)}`,
          "json"
        );
        if (response && response.status === 200 && response.data) {
          const data = response.data.data || response.data;
          return makeResponse(c, RESPONSE_CODE.OK, data);
        }
      } catch (error) {
        c.var.app.logger
          .getLogger("fetch")
          .error(
            `Failed to fetch /lg/routes/${prefix} from router ${r.dataValues.uuid}: ${error}`
          );
        continue;
      }
    }
    return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
  }

  // Collect unique routers the user has sessions on
  const routerUuids = [...new Set(sessions.map((s) => s.dataValues.router))];

  // Try each router until we get a successful response
  for (const routerUuid of routerUuids) {
    const [url, agentSecret] = await getRouterCbParams(c, routerUuid);
    if (!url || !agentSecret) continue;

    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/routes/${encodeURIComponent(prefix)}`,
        "json"
      );
      if (response && response.status === 200 && response.data) {
        const data = response.data.data || response.data;
        return makeResponse(c, RESPONSE_CODE.OK, data);
      }
    } catch (error) {
      c.var.app.logger
        .getLogger("fetch")
        .error(
          `Failed to fetch /lg/routes/${prefix} from router ${routerUuid}: ${error}`
        );
      continue;
    }
  }

  return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
}

// GET /lg/ping?target=<ip>[&router=<uuid>] — authenticated
async function handlePing(c) {
  const target = c.req.query("target");
  if (!target) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST, null, "Missing 'target' query parameter");

  // Rate limit check
  const rateLimit = checkRateLimit(c.var.state.asn);
  if (rateLimit.limited) {
    c.header("Retry-After", String(rateLimit.retryAfter));
    return c.json(
      { code: 429, message: `Rate limit exceeded. Try again in ${rateLimit.retryAfter}s.`, data: null },
      429
    );
  }

  // DN42 IP check
  if (!isDn42Address(target)) {
    return c.json(
      { code: 403, message: "Target must be a DN42 address (172.20.0.0/14 or fd00::/8)", data: null },
      403
    );
  }

  const routerUuid = c.req.query("router");
  if (routerUuid) {
    const router = await ensurePublicRouter(c, routerUuid);
    if (!router) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

    const [url, agentSecret] = await getRouterCbParams(c, routerUuid);
    if (!url || !agentSecret) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/ping?target=${encodeURIComponent(target)}`,
        "json",
        { timeout: PING_FETCH_TIMEOUT_MS }
      );
      if (response && response.status === 200 && response.data) {
        return makeResponse(c, RESPONSE_CODE.OK, response.data.data || response.data);
      }
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    } catch (error) {
      c.var.app.logger.getLogger("fetch").error(`Ping failed on router ${routerUuid}: ${error}`);
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    }
  }

  // No router specified — try user's routers, then fall back to public
  const userAsn = Number(c.var.state.asn);
  let routerUuids = [];
  try {
    const sessions = await c.var.app.models.bgpSessions.findAll({
      attributes: ["router"],
      where: { asn: userAsn },
    });
    if (sessions && sessions.length > 0) {
      routerUuids = [...new Set(sessions.map(s => s.dataValues.router))];
    }
  } catch (_) {}

  if (routerUuids.length === 0) {
    try {
      const publicRouters = await c.var.app.models.routers.findAll({
        attributes: ["uuid"],
        where: { public: true },
      });
      if (publicRouters && publicRouters.length > 0) {
        routerUuids = publicRouters.map(r => r.dataValues.uuid);
      }
    } catch (_) {}
  }

  if (routerUuids.length === 0) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);

  // Try each router
  for (const rid of routerUuids) {
    const [url, agentSecret] = await getRouterCbParams(c, rid);
    if (!url || !agentSecret) continue;
    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/ping?target=${encodeURIComponent(target)}`,
        "json",
        { timeout: PING_FETCH_TIMEOUT_MS }
      );
      if (response && response.status === 200 && response.data) {
        const data = response.data.data || response.data;
        if (data && typeof data === "object") data.router = rid;
        return makeResponse(c, RESPONSE_CODE.OK, data);
      }
    } catch (error) {
      continue;
    }
  }

  return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
}

// GET /lg/traceroute?target=<ip>[&router=<uuid>] — authenticated
async function handleTraceroute(c) {
  const target = c.req.query("target");
  if (!target) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST, null, "Missing 'target' query parameter");

  // Rate limit check
  const rateLimit = checkRateLimit(c.var.state.asn);
  if (rateLimit.limited) {
    c.header("Retry-After", String(rateLimit.retryAfter));
    return c.json(
      { code: 429, message: `Rate limit exceeded. Try again in ${rateLimit.retryAfter}s.`, data: null },
      429
    );
  }

  // DN42 IP check
  if (!isDn42Address(target)) {
    return c.json(
      { code: 403, message: "Target must be a DN42 address (172.20.0.0/14 or fd00::/8)", data: null },
      403
    );
  }

  const routerUuid = c.req.query("router");
  if (routerUuid) {
    const router = await ensurePublicRouter(c, routerUuid);
    if (!router) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

    const [url, agentSecret] = await getRouterCbParams(c, routerUuid);
    if (!url || !agentSecret) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/traceroute?target=${encodeURIComponent(target)}`,
        "json",
        { timeout: TRACEROUTE_FETCH_TIMEOUT_MS }
      );
      if (response && response.status === 200 && response.data) {
        return makeResponse(c, RESPONSE_CODE.OK, response.data.data || response.data);
      }
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    } catch (error) {
      c.var.app.logger.getLogger("fetch").error(`Traceroute failed on router ${routerUuid}: ${error}`);
      return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
    }
  }

  // No router specified — try user's routers, then fall back to public
  const userAsn = Number(c.var.state.asn);
  let routerUuids = [];
  try {
    const sessions = await c.var.app.models.bgpSessions.findAll({
      attributes: ["router"],
      where: { asn: userAsn },
    });
    if (sessions && sessions.length > 0) {
      routerUuids = [...new Set(sessions.map(s => s.dataValues.router))];
    }
  } catch (_) {}

  if (routerUuids.length === 0) {
    try {
      const publicRouters = await c.var.app.models.routers.findAll({
        attributes: ["uuid"],
        where: { public: true },
      });
      if (publicRouters && publicRouters.length > 0) {
        routerUuids = publicRouters.map(r => r.dataValues.uuid);
      }
    } catch (_) {}
  }

  if (routerUuids.length === 0) return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);

  for (const rid of routerUuids) {
    const [url, agentSecret] = await getRouterCbParams(c, rid);
    if (!url || !agentSecret) continue;
    try {
      const response = await c.var.app.fetch.get(
        `${url}/lg/traceroute?target=${encodeURIComponent(target)}`,
        "json",
        { timeout: TRACEROUTE_FETCH_TIMEOUT_MS }
      );
      if (response && response.status === 200 && response.data) {
        const data = response.data.data || response.data;
        if (data && typeof data === "object") data.router = rid;
        return makeResponse(c, RESPONSE_CODE.OK, data);
      }
    } catch (error) {
      continue;
    }
  }

  return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
}

export default async function (c) {
  const path = c.req.path;

  // GET /lg/protocols — public
  if (path === "/lg/protocols" || path === "/lg/protocols/") {
    return await listProtocols(c);
  }

  // GET /lg/protocols/:name — authenticated
  const protocolMatch = path.match(/^\/lg\/protocols\/([^/]+)$/);
  if (protocolMatch) {
    return await getProtocolDetail(c);
  }

  // GET /lg/routes/:prefix — authenticated (prefix may contain slashes)
  const routesMatch = path.match(/^\/lg\/routes\/(.+)$/);
  if (routesMatch) {
    let decodedPrefix;
    try {
      decodedPrefix = decodeURIComponent(routesMatch[1]);
    } catch {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }
    return await getRoutes(c, decodedPrefix);
  }

  // GET /lg/ping?target=... — authenticated
  if (path === "/lg/ping" || path === "/lg/ping/") {
    return await handlePing(c);
  }

  // GET /lg/traceroute?target=... — authenticated
  if (path === "/lg/traceroute" || path === "/lg/traceroute/") {
    return await handleTraceroute(c);
  }

  return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
}
