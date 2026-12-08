/*
*******************************************************************
handlers/services/peeringService.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { makeResponse, RESPONSE_CODE } from "../../common/packet.js";
import { randomUUID } from "crypto";
import {
  nullOrEmpty,
  IPV4_REGEX,
  IPV6_REGEX,
  ASN_MAX,
  ASN_MIN,
  bcryptGenHash,
  bcryptGenSalt,
} from "../../common/helper.js";
import { getProbeSnapshots, attachProbeSnapshots, createEmptyProbeSnapshot } from "./probeService.js";

// Routing Policy
// FULL 0:
//  Send all valid routes.  Receive all valid routes.
//  Send received routes to:
//  - Full-table peers
//  - Downstream peer

// TRANSIT 1:
//  Send our valid self and downstream routes. Receive all valid routes.
//  Send received routes to:
//  - Full-table peers
//  - Downstream peers

// PEER 2:
//  Send our valid self and downstream routes. Receive remote owned valid and remtoe downstream routes.
//  Send received routes to:
//  - Full-table peers
//  - Downstream peers

// DOWNSTREAM 3:
//  Send all valid routes. Receive remote owned valid and remote downstream routes.
//  Send received routes to:
//  - Full-table peers
//  - Transit peers
//  - Downstream peers

// UPSTREAM 4: (admin)
//  receive all valid routes
//  send self routes and downstream routes to remote
const ROUTING_POLICY = {
  FULL: 0,
  TRANSIT: 1,
  PEER: 2,
  DOWNSTREAM: 3,
  UPSTREAM: 4,
};

// Peering Session Status
export const PEERING_STATUS = {
  DELETED: 0, // Used for Agent Callback, not used in DB
  DISABLED: 1,
  ENABLED: 2,
  PENDING_APPROVAL: 3,
  QUEUED_FOR_SETUP: 4,
  QUEUED_FOR_DELETE: 5,
  PROBLEM: 6,
  TEARDOWN: 7,
};

const AUTHORIZATION_HEADER = "Authorization";

const DIRECT_IFACE_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/;
export const IX_TYPE_REGEX = /^ix:([a-zA-Z0-9][a-zA-Z0-9_-]{0,31})$/;
const HOSTNAME_REGEX = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export function extractIxId(linkType) {
  if (typeof linkType !== "string") return null;
  const m = IX_TYPE_REGEX.exec(linkType);
  return m ? m[1] : null;
}

export function isIxLinkType(linkType) {
  return extractIxId(linkType) !== null;
}

function isDirectLikeLinkType(linkType) {
  return linkType === "direct" || isIxLinkType(linkType);
}

function getSharedInterfaceCacheKey(routerUuid, linkType) {
  const ixId = extractIxId(linkType);
  if (ixId) return `router:${routerUuid}:ixInterface:${ixId}`;
  return `router:${routerUuid}:directInterface`;
}

function isSafePhysicalInterfaceName(candidate) {
  return (
    typeof candidate === "string" &&
    DIRECT_IFACE_REGEX.test(candidate) &&
    candidate !== "." &&
    candidate !== ".."
  );
}

function parseHostPortEndpoint(raw) {
  const s = String(raw).trim();
  if (!s || /[\s/@?#\\]/.test(s)) return null;
  let host = "";
  let portStr = "";
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx === -1 || s[closeIdx + 1] !== ":") return null;
    host = s.slice(1, closeIdx);
    portStr = s.slice(closeIdx + 2);
    if (!IPV6_REGEX.test(host)) return null;
  } else {
    const colonIdx = s.lastIndexOf(":");
    if (colonIdx <= 0 || s.indexOf(":") !== colonIdx) return null;
    host = s.slice(0, colonIdx);
    portStr = s.slice(colonIdx + 1);
    if (!IPV4_REGEX.test(host) && !HOSTNAME_REGEX.test(host)) return null;
    if (host.length > 253) return null;
  }
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return s.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}

export async function getRouterCbParams(c, routerUuid, transaction = null, requirePublic = true) {
  const where = { uuid: routerUuid };
  if (requirePublic) where.public = true;
  const options = {
    attributes: ["agent_secret", "callback_url"],
    where,
  };
  if (transaction !== null) Object.assign(options, { transaction });
  const result = await c.var.app.models.routers.findOne(options);
  return result
    ? [result.dataValues.callback_url, result.dataValues.agent_secret]
    : [null, null];
}

export async function getBgpSession(c, uuid, transaction = null) {
  const options = {
    attributes: [
      "router",
      "asn",
      "status",
      "ipv4",
      "ipv6",
      "ipv6_link_local",
      "type",
      "extensions",
      "interface",
      "endpoint",
      "credential",
      "data",
      "mtu",
      "policy",
      "last_error",
      "created_at",
      "updated_at"
    ],
    where: {
      uuid,
    },
  };
  if (transaction !== null) Object.assign(options, { transaction });
  const result = await c.var.app.models.bgpSessions.findOne(options);
  return result
    ? {
        router: result.dataValues.router,
        asn: result.dataValues.asn,
        status: result.dataValues.status,
        ipv4: result.dataValues.ipv4,
        ipv6: result.dataValues.ipv6,
        ipv6LinkLocal: result.dataValues.ipv6_link_local,
        type: result.dataValues.type,
        extensions: result.dataValues.extensions
          ? JSON.parse(result.dataValues.extensions)
          : [],
        interface: result.dataValues.interface,
        endpoint: result.dataValues.endpoint,
        credential: result.dataValues.credential,
        data: result.dataValues.data ? JSON.parse(result.dataValues.data) : "",
        mtu: result.dataValues.mtu,
        policy: result.dataValues.policy,
        lastError: result.dataValues.last_error,
        createdAt: result.dataValues.created_at,
        updatedAt: result.dataValues.updated_at
      }
    : null;
}

function canSessionBeModified(status) {
  return ![
    PEERING_STATUS.DELETED, // never
    PEERING_STATUS.PENDING_APPROVAL,
    PEERING_STATUS.QUEUED_FOR_DELETE,
    PEERING_STATUS.QUEUED_FOR_SETUP,
    PEERING_STATUS.TEARDOWN,
  ].includes(status);
}

export async function generalAgentHandler(c, action) {
  const sessionUuid = c.var.body.session;
  const routerUuid = c.var.body.router;

  if (
    nullOrEmpty(sessionUuid) ||
    typeof sessionUuid !== "string" ||
    nullOrEmpty(routerUuid) ||
    typeof routerUuid !== "string"
  )
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const transaction = await c.var.app.sequelize.transaction();
  try {
    const session = await getBgpSession(c, sessionUuid, transaction);
    if (!session) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
    }

    const isAdmin = await isUserAdmin(c);

    // Reject requests are not belonging to this user
    if (session.asn !== Number(c.var.state.asn) && !isAdmin) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    // Ensure router matches the session's actual router
    if (session.router !== routerUuid) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    // Peering session is locked and user is not admin
    if (
      !canSessionBeModified(session.status) &&
      action !== "delete" &&
      !isAdmin
    ) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    const [url, agentSecret] = await getRouterCbParams(
      c,
      session.router,
      transaction,
      !isAdmin
    );
    if (!url || !agentSecret) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    }

    let newStatus = PEERING_STATUS.DISABLED;
    switch (action) {
      case "enable":
        newStatus = PEERING_STATUS.ENABLED;
        break;
      case "approve":
        newStatus = PEERING_STATUS.QUEUED_FOR_SETUP;
        break;
      case "teardown":
        newStatus = PEERING_STATUS.TEARDOWN;
        break;
      case "delete":
        newStatus = PEERING_STATUS.QUEUED_FOR_DELETE;
        break;
      case "disable":
        newStatus = PEERING_STATUS.DISABLED;
        break;
      default:
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }
    await c.var.app.models.bgpSessions.update(
      {
        status: newStatus,
      },
      { where: { uuid: sessionUuid }, transaction }
    );

    await transaction.commit();
    requestAgentToSync(c, url, agentSecret, routerUuid).catch((error) => {
      c.var.app.logger
        .getLogger("fetch")
        .error(`Failed to request agent to sync: ${error}`);
    });
  } catch (error) {
    await transaction.rollback();
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
  }

  return makeResponse(c, RESPONSE_CODE.OK);
}

export async function queryPeeringSession(c) {
  const sessionUuid = c.var.body.session;
  if (nullOrEmpty(sessionUuid) || typeof sessionUuid !== "string")
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const session = await getBgpSession(c, sessionUuid);
  if (!session) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  // Reject requests are not belonging to this user
  if (!(await isUserAdmin(c)) && session.asn !== Number(c.var.state.asn))
    return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  let data = await c.var.app.redis.getData(`session:${sessionUuid}`);
  if (!data) {
    data = {};
  }

  data.data = session.data || "";

  return makeResponse(c, RESPONSE_CODE.OK, data);
}

export async function enumPeeringSessions(c, enumAll = false) {
  const sessions = [];
  try {
    const options = {
      attributes: [
        "uuid",
        "router",
        "asn",
        "status",
        "ipv4",
        "ipv6",
        "ipv6_link_local",
        "type",
        "extensions",
        "interface",
        "endpoint",
        "credential",
        "data",
        "mtu",
        "policy",
        "last_error",
        "created_at",
        "updated_at"
      ],
    };
    if (!enumAll) {
      options.where = {
        asn: Number(c.var.state.asn),
      };
    }
    const result = await c.var.app.models.bgpSessions.findAll(options);
    const enumCache = new Map();
    for (let i = 0; i < result.length; i++) {
      const data = {
        uuid: result[i].dataValues.uuid,
        router: result[i].dataValues.router,
        asn: result[i].dataValues.asn,
        status: result[i].dataValues.status,
        ipv4: result[i].dataValues.ipv4,
        ipv6: result[i].dataValues.ipv6,
        ipv6LinkLocal: result[i].dataValues.ipv6_link_local,
        type: result[i].dataValues.type,
        extensions: result[i].dataValues.extensions
          ? JSON.parse(result[i].dataValues.extensions)
          : [],
        interface: result[i].dataValues.interface,
        endpoint: result[i].dataValues.endpoint,
        credential: result[i].dataValues.credential,
        data: result[i].dataValues.data
          ? JSON.parse(result[i].dataValues.data)
          : "",
        mtu: result[i].dataValues.mtu,
        policy: result[i].dataValues.policy,
        lastError: result[i].dataValues.last_error,
        createdAt: result[i].dataValues.created_at,
        updatedAt: result[i].dataValues.updated_at
      };
      let hasCache = enumCache.has(data.asn);
      const summary = hasCache
        ? enumCache.get(data.asn)
        : await c.var.app.redis.getData(`enum:${data.asn}`);
      if (summary) {
        if (!hasCache) enumCache.set(data.asn, summary);
        const summaryArr = summary[result[i].dataValues.uuid];
        if (summaryArr && Array.isArray(summaryArr)) {
          const bgpStatus = summaryArr.map((s) => {
            return {
              name: s.name || "",
              state: s.state || "",
              info: s.info || "",
              type: s.type || "",
              since: s.since || "",
            };
          });
          Object.assign(data, {
            bgpStatus,
          });
        }
      }
      sessions.push(data);
    }

    await attachProbeSnapshots(c, sessions, (session) => session.uuid);
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }
  return makeResponse(c, RESPONSE_CODE.OK, { sessions });
}

export async function nodeInfo(c) {
  const data = c.var.body.data || "";
  const routerUuid = c.var.body.router;
  const _asn = c.var.body.asn;

  if (nullOrEmpty(routerUuid) || typeof routerUuid !== "string")
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  // Determine ASN: use submitted ASN for admin, otherwise use logged-in user's ASN
  const isAdmin = await isUserAdmin(c);
  let peerAsn = Number(c.var.state.asn);
  if (isAdmin && !nullOrEmpty(_asn) && typeof _asn === "number" && !isNaN(_asn)) {
    peerAsn = _asn;
  }

  const [url, agentSecret] = await getRouterCbParams(c, routerUuid, null, !isAdmin);
  if (!url || !agentSecret)
    return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);

  // Count existing sessions for this ASN on this router
  const existingSessionCount = await c.var.app.models.bgpSessions.count({
    where: {
      router: routerUuid,
      asn: peerAsn,
    },
  });

  const salt = await bcryptGenSalt();
  const token = await bcryptGenHash(`${agentSecret}${routerUuid}`, salt);
  const response = await c.var.app.fetch.post(
    `${url}/info`,
    {
      asn: peerAsn,
      existingSessionCount,
      data,
    },
    "json",
    {
      headers: {
        [AUTHORIZATION_HEADER]: `Bearer ${token}`,
      },
    }
  );

  if (
    !response ||
    response.status !== 200 ||
    nullOrEmpty(response.data) ||
    response.data.code !== 0
  ) {
    c.var.app.logger
      .getLogger("fetch")
      .error(
        `Calling router's callback failed: ${
          response
            ? `HTTP Status ${response.status}, Code: ${
                response.data?.code ?? "None"
              }${
                response.data?.message
                  ? `, Message: ${response.data.message}`
                  : ""
              }`
            : "Null response"
        }`
      );
    return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
  }
  // Cache authoritative physical interface name returned by the agent (direct or ix:<id>)
  const requestedLinkType = data?.linkType;
  const directIf = response.data.data?.directLocalIps?.defaultInterface;
  if (isDirectLikeLinkType(requestedLinkType) && isSafePhysicalInterfaceName(directIf)) {
    await c.var.app.redis.setDataEx(
      getSharedInterfaceCacheKey(routerUuid, requestedLinkType),
      directIf,
      3600
    );
  }
  return makeResponse(c, RESPONSE_CODE.OK, response.data.data);
}

// Cache for NET_ASN to avoid querying the DB on every isUserAdmin() call.
// Invalidated when the admin updates the config.
let _cachedNetAsn = null;

export function invalidateNetAsnCache() {
  _cachedNetAsn = null;
}

export async function isUserAdmin(c) {
  try {
    const state = c.var.state;
    if (!state || !state.asn) return false;

    if (_cachedNetAsn === null) {
      const rawNetAsn =
        (
          await c.var.app.models.settings.findOne({
            attributes: ["value"],
            where: { key: "NET_ASN" },
          })
        )?.dataValues?.value || "";
      _cachedNetAsn = String(rawNetAsn).replace(/^AS/i, "").trim();
    }

    const tokenAsn = String(state.asn).replace(/^AS/i, "").trim();
    if (!_cachedNetAsn || !tokenAsn || _cachedNetAsn !== tokenAsn) return false;

    return true;
  } catch (error) {
    c.var.app.logger.getLogger("auth").error(error);
    return false;
  }
}

export async function setPeeringSession(c, modify = false) {
  const routerUuid = c.var.body.router;
  const _ipv4 = c.var.body.ipv4;
  const _ipv6 = c.var.body.ipv6;
  const _ipv6_link_local = c.var.body.ipv6LinkLocal;
  const _type = c.var.body.type;
  const _extensions = c.var.body.extensions;
  let _endpoint = c.var.body.endpoint;
  const _credential = c.var.body.credential;
  const _data = c.var.body.data;
  const _mtu = c.var.body.mtu;
  const _policy = c.var.body.policy;
  const _sessionUuid = c.var.body.session;

  if (
    nullOrEmpty(routerUuid) ||
    typeof routerUuid !== "string" ||
    (nullOrEmpty(_ipv4) &&
      nullOrEmpty(_ipv6) &&
      nullOrEmpty(_ipv6_link_local)) ||
    nullOrEmpty(_type) ||
    typeof _type !== "string" ||
    nullOrEmpty(_data) ||
    !Array.isArray(_extensions) ||
    _extensions.some((e) => typeof e !== "string") ||
    (modify && (nullOrEmpty(_sessionUuid) || typeof _sessionUuid !== "string"))
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  let isAdmin = false;
  try {
    isAdmin = await isUserAdmin(c);
  } catch {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  const _asn = c.var.body.asn;
  if (
    isAdmin &&
    (nullOrEmpty(_asn) ||
      typeof _asn !== "number" ||
      isNaN(_asn) ||
      _asn < ASN_MIN ||
      _asn > ASN_MAX)
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  if (
    nullOrEmpty(_policy) ||
    typeof _policy !== "number" ||
    isNaN(_policy) ||
    !Object.values(ROUTING_POLICY).includes(_policy) ||
    (!isAdmin && _policy === ROUTING_POLICY.UPSTREAM)
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  if (
    nullOrEmpty(_mtu) ||
    typeof _mtu !== "number" ||
    !Number.isInteger(_mtu) ||
    _mtu < 1280 ||
    _mtu > 9999
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  if (
    (!nullOrEmpty(_ipv4) && typeof _ipv4 !== "string") ||
    (!nullOrEmpty(_ipv6) && typeof _ipv6 !== "string") ||
    (!nullOrEmpty(_ipv6_link_local) && typeof _ipv6_link_local !== "string") ||
    (!nullOrEmpty(_ipv4) && !IPV4_REGEX.test(_ipv4)) ||
    (!nullOrEmpty(_ipv6) && !IPV6_REGEX.test(_ipv6)) ||
    (!nullOrEmpty(_ipv6_link_local) && !IPV6_REGEX.test(_ipv6_link_local)) ||
    (!nullOrEmpty(_endpoint) && typeof _endpoint !== "string") ||
    (!nullOrEmpty(_credential) && typeof _credential !== "string")
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  if (
    nullOrEmpty(_credential) &&
    _type !== "gre" &&
    _type !== "ip6gre" &&
    !isDirectLikeLinkType(_type)
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  if (!nullOrEmpty(_endpoint)) {
    _endpoint = _endpoint.trim();
    if (_endpoint !== "") {
      if (_type === "gre") {
        if (!IPV4_REGEX.test(_endpoint)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      } else if (_type === "ip6gre") {
        if (!IPV6_REGEX.test(_endpoint)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      } else if (isDirectLikeLinkType(_type)) {
        if (!IPV4_REGEX.test(_endpoint) && !IPV6_REGEX.test(_endpoint)) {
          return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
        }
      } else {
        const parsed = parseHostPortEndpoint(_endpoint);
        if (!parsed) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
        _endpoint = parsed;
      }
    }
  }

  const transaction = await c.var.app.sequelize.transaction();
  try {
    const [url, agentSecret] = await getRouterCbParams(
      c,
      routerUuid,
      transaction,
      !isAdmin
    );
    if (!url || !agentSecret) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    }

    const routerWhere = { uuid: routerUuid };
    if (!isAdmin) routerWhere.public = true;
    if (!modify && !isAdmin) routerWhere.open_peering = true;

    const routerQuery = await c.var.app.models.routers.findOne({
      attributes: [
        "auto_peering",
        "session_capacity",
        "ipv4",
        "ipv6",
        "ipv6_link_local",
        "link_types",
        "extensions",
        "allowed_policies"
      ],
      where: routerWhere,
      transaction,
    });

    if (!routerQuery) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    }

    // Validate type, policy and extensions
    let extensions = [];
    try {
      extensions = _extensions;
      const allowedTypes = JSON.parse(routerQuery.dataValues.link_types || "[]");
      const allowedPolicies = JSON.parse(routerQuery.dataValues.allowed_policies || "[]");
      const allowedExtensions = JSON.parse(routerQuery.dataValues.extensions || "[]");
      const typeExist = Array.isArray(allowedTypes) && allowedTypes.includes(_type);
      const policyAllowed = Array.isArray(allowedPolicies) && allowedPolicies.includes(_policy);
      const extensionExist =
        extensions.length === 0 ||
        (Array.isArray(allowedExtensions) &&
          extensions.every((_e) => allowedExtensions.includes(_e)));
      if (!typeExist || !policyAllowed || !extensionExist) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }
    } catch {
      // This also supresses JSON exception
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    // Check whether the router is available to add a new session or modify existing one
    if (!modify && routerQuery.dataValues.session_capacity <= 0) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    }

    const capacity = routerQuery.dataValues.session_capacity;
    const routerSessionCount = await c.var.app.models.bgpSessions.count({
      where: {
        router: routerUuid,
      },
      transaction,
    });

    if (!modify && capacity - routerSessionCount <= 0) {
      await transaction.rollback();
      return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
    }

    // router is open and has enough capacity for new peerings or modify existing one
    let ifname = "";
    let session = null;
    let sessionUuid = _sessionUuid; // Use existing UUID for modify
    const peerAsn = isAdmin ? _asn : Number(c.var.state.asn);
    const resolveSharedInterface = async (linkType) => {
      const cacheKey = getSharedInterfaceCacheKey(routerUuid, linkType);
      let verifiedIf = await c.var.app.redis.getData(cacheKey);
      if (!isSafePhysicalInterfaceName(verifiedIf)) {
        const salt = await bcryptGenSalt();
        const token = await bcryptGenHash(`${agentSecret}${routerUuid}`, salt);
        const agentResp = await c.var.app.fetch.post(
          `${url}/info`,
          { asn: peerAsn, existingSessionCount: 0, data: { linkType, bgpExtensions: extensions } },
          "json",
          { headers: { [AUTHORIZATION_HEADER]: `Bearer ${token}` } }
        );
        const candidate = agentResp?.status === 200 ? agentResp.data?.data?.directLocalIps?.defaultInterface : null;
        if (isSafePhysicalInterfaceName(candidate)) {
          verifiedIf = candidate;
          await c.var.app.redis.setDataEx(cacheKey, verifiedIf, 3600);
        } else {
          verifiedIf = null;
        }
      }
      return isSafePhysicalInterfaceName(verifiedIf) ? verifiedIf : null;
    };

    const checkIfNameExist = async (interfaceName) => {
      const ifNameCount = await c.var.app.models.bgpSessions.count({
        where: {
          router: routerUuid,
          asn: peerAsn,
          interface: interfaceName,
        },
        transaction,
      });
      return ifNameCount !== 0;
    };

    if (modify) {
      session = await getBgpSession(c, _sessionUuid, transaction);
      if (!session) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
      }
      // Enforce session ownership and router immutability (fixes modify IDOR)
      if (!isAdmin && session.asn !== Number(c.var.state.asn)) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
      }
      if (session.router !== routerUuid) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }
      if (!isAdmin && !canSessionBeModified(session.status)) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }
      if (isDirectLikeLinkType(_type)) {
        if (session.type === _type) {
          // Preserve physical/IX interface name verbatim
          ifname = session.interface;
        } else {
          // Switched to direct or a different IX: resolve authoritative interface from agent
          const resolved = await resolveSharedInterface(_type);
          if (!resolved) {
            await transaction.rollback();
            return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
          }
          ifname = resolved;
        }
      } else if (isDirectLikeLinkType(session.type)) {
        // Switched away from a shared physical/IX interface to a tunnel: generate fresh tunnel name
        const uuidSuffix = sessionUuid.slice(-6);
        const asnSuffix = (peerAsn % 100000).toString();
        ifname = `as${asnSuffix}_${uuidSuffix}`;
      } else {
        ifname = session.interface.replace(/-/g, "_");
      }

      if (ifname !== session.interface && (await checkIfNameExist(ifname))) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
      }
    } else {
      // Generate UUID for new session
      sessionUuid = randomUUID();

      if (isDirectLikeLinkType(_type)) {
        // Never trust client-supplied interface names: use agent-verified interface
        const resolved = await resolveSharedInterface(_type);
        if (!resolved) {
          await transaction.rollback();
          return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
        }
        ifname = resolved;
      } else {
        // Extract last 6 characters of UUID for interface naming (15 char limit)
        // Use underscore instead of dash for BIRD compatibility
        const uuidSuffix = sessionUuid.slice(-6);
        const asnSuffix = (peerAsn % 100000).toString();
        ifname = `as${asnSuffix}_${uuidSuffix}`;
      }

      // Check if a session with this (router, asn, interface) already exists
      if (await checkIfNameExist(ifname)) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.ROUTER_NOT_AVAILABLE);
      }
    }

    const options = {
      uuid: sessionUuid, // Use the pre-generated or existing UUID
      router: routerUuid,
      asn: peerAsn,
      status: routerQuery.dataValues.auto_peering
        ? PEERING_STATUS.QUEUED_FOR_SETUP
        : PEERING_STATUS.PENDING_APPROVAL,
      ipv4: _ipv4 || null,
      ipv6: _ipv6 || null,
      ipv6LinkLocal: _ipv6_link_local || null,
      type: _type,
      extensions: JSON.stringify(extensions),
      interface: ifname,
      endpoint: _endpoint || null,
      credential: _credential || null,
      data: JSON.stringify(_data),
      mtu: _mtu,
      policy: _policy,
      lastError: null,
    };
    if (modify && _sessionUuid) {
      const updateWhere = { uuid: _sessionUuid, router: routerUuid };
      if (!isAdmin) updateWhere.asn = peerAsn;
      await c.var.app.models.bgpSessions.update(
        options,
        { where: updateWhere, transaction }
      );
    } else {
      await c.var.app.models.bgpSessions.create(options, { transaction });
    }

    await transaction.commit();
    if (routerQuery.dataValues.auto_peering) {
      requestAgentToSync(c, url, agentSecret, routerUuid).catch((error) => {
        c.var.app.logger
          .getLogger("fetch")
          .error(`Failed to request agent to sync: ${error}`);
      });
    }
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    await transaction.rollback();
    return makeResponse(c, RESPONSE_CODE.ROUTER_OPERATION_FAILED);
  }

  return makeResponse(c, RESPONSE_CODE.OK);
}

export async function getPeeringSession(c) {
  const sessionUuid = c.var.body.session;
  if (nullOrEmpty(sessionUuid) || typeof sessionUuid !== "string")
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const session = await getBgpSession(c, sessionUuid);
  if (!session) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  // Reject requests are not belonging to this user
  if (!(await isUserAdmin(c)) && session.asn !== Number(c.var.state.asn))
    return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  const probeSnapshots = await getProbeSnapshots(c, [sessionUuid]);
  const probe = probeSnapshots.get(sessionUuid);
  session.probe = probe || createEmptyProbeSnapshot();

  // Backfill lastError from Redis BGP status when DB has no error recorded.
  // BIRD reports protocol-level errors (e.g. "Neighbor lost") that the agent
  // stores in Redis but only writes to the DB on session status transitions.
  if (!session.lastError) {
    try {
      const enumData = await c.var.app.redis.getData(`enum:${session.asn}`);
      if (enumData) {
        const protocols = enumData[sessionUuid];
        if (protocols && Array.isArray(protocols)) {
          for (const proto of protocols) {
            const info = proto.info || "";
            if (info.toLowerCase().startsWith("error")) {
              session.lastError = info;
              break;
            }
          }
        }
      }
    } catch {
      // Redis read failure is non-fatal
    }
  }

  return makeResponse(c, RESPONSE_CODE.OK, { session });
}

export async function deleteDbSession(c, sessionUuid) {
  const rows = await c.var.app.models.bgpSessions.destroy({
    where: { uuid: sessionUuid },
  });
  if (rows !== 1) throw new Error(`Unexpected affected rows. ${rows}`);
}

export async function modifyDbSessionStatus(c, sessionUuid, status, lastError) {
  const truncatedError =
    typeof lastError === "string" && lastError.length > 255
      ? lastError.slice(0, 255)
      : lastError || null;
  await c.var.app.models.bgpSessions.update(
    {
      status,
      lastError: truncatedError,
    },
    { where: { uuid: sessionUuid } }
  );
}

export async function requestAgentToSync(c, url, agentSecret, routerUuid) {
  const salt = await bcryptGenSalt();
  const token = await bcryptGenHash(`${agentSecret}${routerUuid}`, salt);
  const response = await c.var.app.fetch.get(`${url}/sync`, "json", {
    headers: {
      [AUTHORIZATION_HEADER]: `Bearer ${token}`,
    },
  });

  if (
    !response ||
    response.status !== 200 ||
    nullOrEmpty(response.data) ||
    response.data.code !== 0
  ) {
    c.var.app.logger
      .getLogger("fetch")
      .error(
        `Calling router's callback failed: ${
          response
            ? `HTTP Status ${response.status}, Code: ${
                response.data?.code ?? "None"
              }${
                response.data?.message
                  ? `, Message: ${response.data.message}`
                  : ""
              }`
            : "Null response"
        }`
      );
  }
}
