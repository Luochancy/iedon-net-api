/*
*******************************************************************
handlers/admin.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { makeResponse, RESPONSE_CODE } from "../common/packet.js";
import {
  nullOrEmpty,
  ASN_MIN,
  ASN_MAX,
  bcryptGenHash,
  bcryptGenSalt,
} from "../common/helper.js";
import {
  enumPeeringSessions,
  queryPeeringSession,
  generalAgentHandler,
  isUserAdmin,
  extractIxId,
  routerSessionTransaction,
} from "./services/peeringService.js";
import {
  getUpdateSettings,
  getLatestAgentRelease,
  computeNodeUpdateStatus,
  triggerAgentRemoteUpdate,
} from "./services/updateService.js";
import sequelize from "sequelize";

export default async function (c) {
  if (!(await isUserAdmin(c))) {
    return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  }
  const action = c.var.body.action;
  return typeof action === "string" && Object.hasOwn(handlers, action)
    ? await handlers[action](c)
    : makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
}

// Strip HTML tags iteratively to prevent nested/malformed tag XSS bypasses
function stripHtmlTags(str) {
  let prev;
  let out = String(str ?? "");
  do {
    prev = out;
    out = out.replace(/<[^>]*>?/g, "");
  } while (out !== prev);
  return out;
}

const handlers = {
  async setPost(c) {
    const { type, postId, category, title, content } = c.var.body;
    if (
      nullOrEmpty(category) ||
      typeof category !== "string" ||
      nullOrEmpty(title) ||
      typeof title !== "string" ||
      nullOrEmpty(content) ||
      typeof content !== "string" ||
      (type !== "add" && type !== "update")
    ) {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    if (type === "update") {
      if (nullOrEmpty(postId) || typeof postId !== "number")
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    try {
      const model = {
        category: stripHtmlTags(category),
        title: stripHtmlTags(title),
        content: stripHtmlTags(content),
      };

      if (type === "update") {
        await c.var.app.models.posts.update(model, {
          where: { post_id: postId },
        });
      } else if (type === "add") {
        await c.var.app.models.posts.create(model);
      }
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    return makeResponse(c, RESPONSE_CODE.OK);
  },

  async deletePost(c) {
    const postId = c.var.body.postId;
    if (nullOrEmpty(postId) || typeof postId !== "number")
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

    try {
      const rows = await c.var.app.models.posts.destroy({
        where: {
          post_id: postId,
        },
      });
      if (rows !== 1) throw new Error(`Unexpected affected rows. ${rows}`);
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    return makeResponse(c, RESPONSE_CODE.OK);
  },

  async enumRouters(c) {
    const routers = [];
    try {
      const result = await c.var.app.models.routers.findAll({
        attributes: [
          "uuid",
          "name",
          "description",
          "location",
          "public",
          "open_peering",
          "auto_peering",
          "session_capacity",
          "callback_url",
          "ipv4",
          "ipv6",
          "ipv6_link_local",
          "link_types",
          "extensions",
          "agent_secret",
          "allowed_policies",
        ],
      });

      // Batch session count via GROUP BY instead of N individual queries
      const routerUuids = result.map((r) => r.dataValues.uuid);
      const sessionCounts = new Map();
      if (routerUuids.length > 0) {
        const counts = await c.var.app.models.bgpSessions.findAll({
          attributes: [
            "router",
            [sequelize.fn("COUNT", sequelize.col("uuid")), "cnt"],
          ],
          where: { router: { [sequelize.Op.in]: routerUuids } },
          group: ["router"],
          raw: true,
        });
        for (const row of counts) {
          sessionCounts.set(row.router, Number(row.cnt));
        }
      }

      // Batch Redis metric fetches
      const metricPromises = routerUuids.map((uuid) =>
        c.var.app.redis
          .getData(`router:${uuid}`)
          .then((m) => [uuid, m || null])
      );
      const metricResults = await Promise.allSettled(metricPromises);
      const metrics = new Map();
      for (const r of metricResults) {
        if (r.status === "fulfilled") metrics.set(r.value[0], r.value[1]);
      }

      for (const r of result) {
        const uuid = r.dataValues.uuid;
        routers.push({
          uuid,
          name: r.dataValues.name,
          description: r.dataValues.description,
          location: r.dataValues.location,
          public: !!r.dataValues.public,
          openPeering: !!r.dataValues.open_peering,
          autoPeering: !!r.dataValues.auto_peering,
          sessionCapacity: r.dataValues.session_capacity,
          callbackUrl: r.dataValues.callback_url,
          sessionCount: sessionCounts.get(uuid) || 0,
          ipv4: r.dataValues.ipv4 || "",
          ipv6: r.dataValues.ipv6 || "",
          ipv6LinkLocal: r.dataValues.ipv6_link_local || "",
          linkTypes: r.dataValues.link_types
            ? JSON.parse(r.dataValues.link_types)
            : [],
          extensions: r.dataValues.extensions
            ? JSON.parse(r.dataValues.extensions)
            : [],
          agentSecret: "",
          hasAgentSecret: Boolean(r.dataValues.agent_secret),
          allowedPolicies: r.dataValues.allowed_policies
            ? JSON.parse(r.dataValues.allowed_policies)
            : [],
          metric: metrics.get(uuid),
        });
      }
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    return makeResponse(c, RESPONSE_CODE.OK, { routers });
  },

  async setRouter(c) {
    const {
      type,
      router,
      name,
      description,
      location,
      openPeering,
      autoPeering,
      sessionCapacity,
      callbackUrl,
      ipv4,
      ipv6,
      ipv6LinkLocal,
      linkTypes,
      extensions,
      agentSecret,
      allowedPolicies,
    } = c.var.body;
    const _public = c.var.body.public;
    if (
      typeof name !== "string" ||
      typeof _public !== "boolean" ||
      typeof openPeering !== "boolean" ||
      typeof autoPeering !== "boolean" ||
      (type === "add" && typeof agentSecret !== "string") ||
      nullOrEmpty(name) ||
      nullOrEmpty(sessionCapacity) ||
      typeof sessionCapacity !== "number" ||
      !Number.isInteger(sessionCapacity) ||
      sessionCapacity < 0 ||
      typeof callbackUrl !== "string" ||
      nullOrEmpty(callbackUrl) ||
      !Array.isArray(linkTypes) ||
      linkTypes.some(
        (e) =>
          typeof e !== "string" ||
          (![
            "wireguard",
            "openvpn",
            "ipsec",
            "gre",
            "ip6gre",
            "direct",
          ].includes(e) &&
            !/^ix:[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(e))
      ) ||
      (!nullOrEmpty(extensions) &&
        (!Array.isArray(extensions) ||
          extensions.some((e) => typeof e !== "string"))) ||
      (!nullOrEmpty(allowedPolicies) &&
        (!Array.isArray(allowedPolicies) ||
          allowedPolicies.some((e) => typeof e !== "number" || isNaN(e)))) ||
      (!nullOrEmpty(description) && typeof description !== "string") ||
      (!nullOrEmpty(location) && typeof location !== "string") ||
      (!nullOrEmpty(ipv4) && typeof ipv4 !== "string") ||
      (!nullOrEmpty(ipv6) && typeof ipv6 !== "string") ||
      (!nullOrEmpty(ipv6LinkLocal) && typeof ipv6LinkLocal !== "string") ||
      (type !== "add" && type !== "update")
    ) {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    if (type === "add") {
      if (nullOrEmpty(agentSecret))
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    if (type === "update") {
      if (nullOrEmpty(router) || typeof router !== "string")
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    let savedUuid = router || null;
    try {
      const normalizedCallbackUrl = callbackUrl.trim().replace(/\/+$/, "");
      const normalizedLocation =
        typeof location === "string" && location.trim()
          ? location.trim().toUpperCase()
          : null;
      const model = {
        name: name.trim(),
        description,
        location: normalizedLocation,
        public: _public,
        openPeering,
        autoPeering,
        sessionCapacity,
        callbackUrl: normalizedCallbackUrl,
        ipv4,
        ipv6,
        ipv6LinkLocal,
        linkTypes: JSON.stringify([...new Set(linkTypes)]),
        extensions: JSON.stringify(Array.isArray(extensions) ? extensions : []),
        allowedPolicies: JSON.stringify(Array.isArray(allowedPolicies) ? allowedPolicies : []),
      };

      if (type === "update" && !nullOrEmpty(agentSecret)) {
        model.agentSecret = agentSecret;
      }

      if (type === "add") {
        model.agentSecret = agentSecret;
      }

      if (type === "update") {
        await c.var.app.models.routers.update(model, {
          where: { uuid: router },
        });
        savedUuid = router;
      } else if (type === "add") {
        const created = await c.var.app.models.routers.create(model);
        savedUuid = created?.dataValues?.uuid || null;
      }
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    return makeResponse(c, RESPONSE_CODE.OK, { router: savedUuid });
  },

  async deleteRouter(c) {
    const routerUuid = c.var.body.router;
    if (nullOrEmpty(routerUuid) || typeof routerUuid !== "string")
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

    const app = c.var.app;
    let linkTypes;
    let transaction;
    try {
      transaction = await routerSessionTransaction(app);
      const existing = await app.models.routers.findOne({
        attributes: ["link_types"],
        where: { uuid: routerUuid },
        transaction,
        lock: transaction.LOCK.UPDATE,
      });
      if (!existing) {
        await transaction.rollback();
        return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
      }
      const sessionCount = await app.models.bgpSessions.count({ where: { router: routerUuid }, transaction });
      if (sessionCount > 0) {
        await transaction.rollback();
        return c.json({
          code: RESPONSE_CODE.CONFLICT,
          message: "Delete this router's sessions and wait for the agent to finish cleanup before deleting the router.",
          data: { sessionCount },
        }, 409);
      }
      linkTypes = existing.dataValues.link_types;
      const rows = await app.models.routers.destroy({ where: { uuid: routerUuid }, transaction });
      if (rows !== 1) throw new Error(`Unexpected affected rows. ${rows}`);
      await transaction.commit();
    } catch (error) {
      if (transaction && !transaction.finished) await transaction.rollback();
      app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }

    const legacyIxKeys = new Set();
    try {
      const parsed = JSON.parse(linkTypes);
      if (Array.isArray(parsed)) {
        for (const type of parsed) {
          const ixId = extractIxId(type);
          if (ixId) legacyIxKeys.add(`router:${routerUuid}:ixInterface:${ixId}`);
        }
      }
    } catch {
      // Ignore malformed legacy metadata.
    }
    const cachedMetric = await app.redis.getData(`router:${routerUuid}`);
    if (Array.isArray(cachedMetric?.ixInterfaces)) {
      for (const ix of cachedMetric.ixInterfaces) {
        if (ix?.id) legacyIxKeys.add(`router:${routerUuid}:ixInterface:${ix.id}`);
      }
    }
    await Promise.allSettled([
      app.redis.deleteData(`router:${routerUuid}`),
      app.redis.deleteData(`router:${routerUuid}:directInterface`),
      ...Array.from(legacyIxKeys).map((key) => app.redis.deleteData(key)),
    ]);
    return makeResponse(c, RESPONSE_CODE.OK);
  },

  async config(c) {
    try {
      const { netAsn, netName, netDesc, footerText, maintenanceText } =
        c.var.body;
      const trimmedAsn = typeof netAsn === "string" ? netAsn.trim() : "";
      const parsedAsn = Number(trimmedAsn);
      if (
        nullOrEmpty(trimmedAsn) ||
        !/^\d+$/.test(trimmedAsn) ||
        !Number.isSafeInteger(parsedAsn) ||
        parsedAsn < ASN_MIN ||
        parsedAsn > ASN_MAX ||
        nullOrEmpty(netName) ||
        typeof netName !== "string" ||
        (netDesc !== undefined && netDesc !== null && typeof netDesc !== "string") ||
        (footerText !== undefined && footerText !== null && typeof footerText !== "string") ||
        (maintenanceText !== undefined && maintenanceText !== null && typeof maintenanceText !== "string")
      ) {
        return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      }
      await c.var.app.models.settings.update(
        { value: trimmedAsn },
        { where: { key: "NET_ASN" } }
      );
      await c.var.app.models.settings.update(
        { value: netName },
        { where: { key: "NET_NAME" } }
      );
      await c.var.app.models.settings.update(
        { value: netDesc || null },
        { where: { key: "NET_DESC" } }
      );
      await c.var.app.models.settings.update(
        { value: footerText || null },
        { where: { key: "FOOTER_TEXT" } }
      );
      await c.var.app.models.settings.update(
        { value: maintenanceText || null },
        { where: { key: "MAINTENANCE_TEXT" } }
      );
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
    return makeResponse(c, RESPONSE_CODE.OK);
  },

  async enumSessions(c) {
    return await enumPeeringSessions(c, true);
  },

  async approveSession(c) {
    return await generalAgentHandler(c, "approve");
  },

  async teardownSession(c) {
    return await generalAgentHandler(c, "teardown");
  },

  async deleteSession(c) {
    return await generalAgentHandler(c, "delete");
  },

  async enableSession(c) {
    return await generalAgentHandler(c, "enable");
  },

  async disableSession(c) {
    return await generalAgentHandler(c, "disable");
  },

  async querySession(c) {
    return await queryPeeringSession(c);
  },

  async checkAgentUpdates(c) {
    const settings = getUpdateSettings(c.var.app);
    if (!settings.enabled) {
      return makeResponse(c, RESPONSE_CODE.OK, {
        enabled: false,
        latest: null,
        defaultDownloadMode: settings.defaultDownloadMode,
        nodes: {},
      });
    }

    try {
      const force = Boolean(c.var.body?.force);
      const latest = await getLatestAgentRelease(c, force);
      const routerRows = await c.var.app.models.routers.findAll({
        attributes: ["uuid"],
      });
      const uuids = routerRows.map((r) => r.dataValues.uuid).filter(Boolean);

      const metricResults = await Promise.allSettled(
        uuids.map((uuid) =>
          c.var.app.redis.getData(`router:${uuid}`).then((m) => [uuid, m || null])
        )
      );

      const nodes = {};
      for (const r of metricResults) {
        if (r.status === "fulfilled") {
          const [uuid, metric] = r.value;
          nodes[uuid] = computeNodeUpdateStatus(metric, latest);
        }
      }

      return makeResponse(c, RESPONSE_CODE.OK, {
        enabled: true,
        latest,
        defaultDownloadMode: settings.defaultDownloadMode,
        nodes,
      });
    } catch (error) {
      c.var.app.logger
        ?.getLogger("app")
        ?.error(`Failed to check agent updates: ${error}`);
      return makeResponse(
        c,
        RESPONSE_CODE.SERVER_ERROR,
        error?.message || "Failed to check agent updates"
      );
    }
  },

  async updateAgent(c) {
    const routerUuid = c.var.body?.router;
    const mode = c.var.body?.mode;
    const tag = c.var.body?.tag;

    if (
      nullOrEmpty(routerUuid) ||
      typeof routerUuid !== "string" ||
      (mode !== undefined && mode !== "direct" && mode !== "relay") ||
      (tag !== undefined && tag !== null && typeof tag !== "string")
    ) {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    const result = await triggerAgentRemoteUpdate(c, routerUuid, { mode, tag });
    if (result.ok) {
      return makeResponse(c, RESPONSE_CODE.OK, result.data);
    }
    return makeResponse(
      c,
      result.code || RESPONSE_CODE.ROUTER_OPERATION_FAILED,
      result.message || "Agent update failed"
    );
  },

  async testRouter(c) {
    const routerUuid = c.var.body?.router;
    if (nullOrEmpty(routerUuid) || typeof routerUuid !== "string") {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    try {
      const row = await c.var.app.models.routers.findOne({
        attributes: ["uuid", "callback_url", "agent_secret"],
        where: { uuid: routerUuid },
      });
      if (!row) {
        return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
      }

      const callbackUrl = String(row.dataValues.callback_url || "")
        .trim()
        .replace(/\/+$/, "");
      const agentSecret = String(row.dataValues.agent_secret || "");

      const metric = await c.var.app.redis.getData(`router:${routerUuid}`);
      const heartbeatTimestamp =
        metric && typeof metric.timestamp === "number" && metric.timestamp > 0
          ? metric.timestamp
          : null;
      const heartbeatOnline = Boolean(
        metric &&
          typeof metric.uptime === "number" &&
          metric.uptime > 0 &&
          (!heartbeatTimestamp || Date.now() - heartbeatTimestamp < 15 * 60 * 1000)
      );

      let reachable = false;
      let authenticated = false;
      let httpStatus = null;
      let sessionCount = null;
      let errorMsg = null;
      const startMs = Date.now();

      if (!callbackUrl) {
        errorMsg = "Callback URL is empty";
      } else {
        try {
          const salt = await bcryptGenSalt();
          const token = await bcryptGenHash(`${agentSecret}${routerUuid}`, salt);
          const resp = await c.var.app.fetch.get(`${callbackUrl}/status`, "json", {
            headers: {
              Authorization: `Bearer ${token}`,
            },
          });
          if (resp && typeof resp.status === "number") {
            reachable = true;
            httpStatus = resp.status;
            if (resp.status === 200 && resp.data?.code === 0) {
              authenticated = true;
              const sessionsObj = resp.data?.data?.sessions;
              if (sessionsObj && typeof sessionsObj === "object") {
                sessionCount = Object.keys(sessionsObj).length;
              }
            } else if (resp.status === 401 || resp.status === 403) {
              errorMsg = "Authentication failed — check routerUuid and agentSecret";
            } else {
              errorMsg =
                resp.data?.message || `Agent returned HTTP ${resp.status}`;
            }
          } else {
            errorMsg = "No response from agent callback URL";
          }
        } catch (fetchErr) {
          errorMsg = fetchErr?.message || "Failed to connect to agent";
        }
      }

      const latencyMs = Date.now() - startMs;

      return makeResponse(c, RESPONSE_CODE.OK, {
        reachable,
        authenticated,
        httpStatus,
        latencyMs,
        sessionCount,
        error: errorMsg,
        heartbeatOnline,
        heartbeatTimestamp,
        agentVersion: metric?.version || null,
        ixInterfaces: Array.isArray(metric?.ixInterfaces)
          ? metric.ixInterfaces
          : null,
      });
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
      return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
    }
  },
};
