/*
*******************************************************************
handlers/agent.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { randomUUID } from "crypto";
import { bcryptCompare } from "../common/helper.js";
import { makeResponse, RESPONSE_CODE } from "../common/packet.js";
import {
  PEERING_STATUS,
  getRouterCbParams,
  isDirectLikeLinkType,
} from "./services/peeringService.js";
import { createEmptyProbeSnapshot, getProbeSnapshots, deleteProbeEntries } from "./services/probeService.js";
import { handleAgentRelayBinaryDownload } from "./services/updateService.js";

async function verifyAgentApiKey(c, router) {
  const header = c.req.header("Authorization");
  if (!header) return false;

  const token = header.split("Bearer\x20")[1];
  if (!token) return false;

  try {
    return await bcryptCompare(
      `${c.var.app.settings.authHandler.agentApiKey}${router}`,
      token
    );
  } catch {
    return false;
  }
}

export default async function (c) {
  const { action, router } = c.req.param();

  if (!(await verifyAgentApiKey(c, router || ""))) {
    return makeResponse(c, RESPONSE_CODE.UNAUTHORIZED);
  }

  const count = await c.var.app.models.routers.count({
    where: {
      uuid: router,
    },
  });
  if (!count) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);

  switch (action) {
    case "report":
      if (c.req.method !== "POST") return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      return await report(c, router);
    case "heartbeat":
      if (c.req.method !== "POST") return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      return await heartbeat(c, router);
    case "sessions":
      return await sessions(c, router);
    case "modify":
      if (c.req.method !== "POST") return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      return await modify(c, router);
    case "probe":
      return await probeSummary(c, router);
    case "update-binary":
      if (c.req.method !== "GET") return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
      return await handleAgentRelayBinaryDownload(c, router);
    default:
      return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
  }
}

async function sessions(c, router) {
  const bgpSessions = [];
  try {
    const result = await c.var.app.models.bgpSessions.findAll({
      attributes: [
        "uuid",
        "asn",
        "router",
        "status",
        "intent_revision",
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
      ],
      where: {
        router,
      },
    });
    for (let i = 0; i < result.length; i++) {
      const data = {
        uuid: result[i].dataValues.uuid,
        asn: result[i].dataValues.asn,
        router: result[i].dataValues.router,
        status: result[i].dataValues.status,
        revision: result[i].dataValues.intent_revision,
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
      };
      bgpSessions.push(data);
    }
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }
  return makeResponse(c, RESPONSE_CODE.OK, { bgpSessions });
}

async function heartbeat(c, router) {
  const {
    version,
    agentVersion,
    agentCommit,
    agentOs,
    agentArch,
    remoteUpdateEnabled,
    ixInterfaces,
    kernel,
    loadAvg,
    uptime,
    rs,
    tx,
    rx,
    tcp,
    udp,
    timestamp,
  } = c.var.body || {};

  const payload = {
    version: version || "",
    kernel: kernel || "",
    loadAvg: loadAvg || "",
    uptime: uptime || 0,
    rs: rs || "",
    tx: tx || 0,
    rx: rx || 0,
    tcp: tcp || 0,
    udp: udp || 0,
    timestamp: timestamp || 0,
  };
  if (typeof agentVersion === "string") payload.agentVersion = agentVersion;
  if (typeof agentCommit === "string") payload.agentCommit = agentCommit;
  if (typeof agentOs === "string") payload.agentOs = agentOs;
  if (typeof agentArch === "string") payload.agentArch = agentArch;
  if (typeof remoteUpdateEnabled === "boolean") {
    payload.remoteUpdateEnabled = remoteUpdateEnabled;
  }
  if (Array.isArray(ixInterfaces)) {
    const IX_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/;
    const IFACE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/;
    payload.ixInterfaces = ixInterfaces
      .filter(
        (ix) =>
          ix &&
          typeof ix === "object" &&
          typeof ix.id === "string" &&
          IX_ID_RE.test(ix.id) &&
          typeof ix.interface === "string" &&
          IFACE_RE.test(ix.interface)
      )
      .slice(0, 32)
      .map((ix) => ({
        id: ix.id,
        name: typeof ix.name === "string" && ix.name.trim() ? ix.name.trim().slice(0, 64) : ix.id,
        interface: ix.interface,
        ipv4: typeof ix.ipv4 === "string" ? ix.ipv4.trim().slice(0, 64) : "",
        ipv6: typeof ix.ipv6 === "string" ? ix.ipv6.trim().slice(0, 64) : "",
        ipv6LinkLocal: typeof ix.ipv6LinkLocal === "string" ? ix.ipv6LinkLocal.trim().slice(0, 64) : "",
        defaultMTU:
          typeof ix.defaultMTU === "number" && Number.isInteger(ix.defaultMTU) && ix.defaultMTU >= 1280 && ix.defaultMTU <= 9999
            ? ix.defaultMTU
            : 1500,
        subnet4: typeof ix.subnet4 === "string" ? ix.subnet4.trim().slice(0, 64) : "",
        subnet6: typeof ix.subnet6 === "string" ? ix.subnet6.trim().slice(0, 64) : "",
        managePeerIP: Boolean(ix.managePeerIP),
        note: typeof ix.note === "string" ? ix.note.trim().slice(0, 200) : "",
      }));
  }

  return makeResponse(
    c,
    (await c.var.app.redis.setData(`router:${router}`, payload))
      ? RESPONSE_CODE.OK
      : RESPONSE_CODE.SERVER_ERROR
  );
}

async function probeSummary(c, router) {
  try {
    const rows = await c.var.app.models.bgpSessions.findAll({
      attributes: ["uuid", "type"],
      where: { router },
    });
    const probeableUuids = rows
      .filter((row) => row.dataValues.uuid && !isDirectLikeLinkType(row.dataValues.type))
      .map((row) => row.dataValues.uuid);
    const probeMap = await getProbeSnapshots(c, probeableUuids);
    const probes = rows
      .filter((row) => Boolean(row.dataValues.uuid))
      .map((row) => {
        const uuid = row.dataValues.uuid;
        const snapshot = isDirectLikeLinkType(row.dataValues.type)
          ? createEmptyProbeSnapshot()
          : probeMap.get(uuid) || createEmptyProbeSnapshot();
        return {
          uuid,
          ipv4: snapshot.ipv4,
          ipv6: snapshot.ipv6,
        };
      });
    return makeResponse(c, RESPONSE_CODE.OK, probes);
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }
}

async function modify(c, router) {
  const { status, expectedStatus, session, revision, lastError } = c.var.body || {};
  if (
    typeof session !== "string" || !session || typeof revision !== "string" || !revision ||
    !validAgentTransition(expectedStatus, status) ||
    (lastError != null && typeof lastError !== "string")
  ) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  const { bgpSessions } = c.var.app.models;
  const where = { uuid: session, router, intentRevision: revision, status: expectedStatus };
  const stale = () => c.json({ code: RESPONSE_CODE.CONFLICT, message: "session intent changed", data: null }, 409);
  try {
    if (status === PEERING_STATUS.DELETED) {
      const current = await bgpSessions.findOne({ attributes: ["asn"], where });
      if (!current || await bgpSessions.destroy({ where }) !== 1) return stale();
      await Promise.allSettled([
        deleteProbeEntries(c, session),
        c.var.app.redis.deleteData(`session:${session}`),
        c.var.app.redis.removeEnumSession(`enum:${current.dataValues.asn}`, session),
      ]);
    } else {
      const [updated] = await bgpSessions.update({ status, lastError: lastError?.slice(0, 255) || null }, { where });
      if (updated !== 1) return stale();
    }
  } catch (error) {
    c.var.app.logger.getLogger("app").error(error);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }
  return makeResponse(c, RESPONSE_CODE.OK);
}

function validAgentTransition(expected, status) {
  const { ENABLED, PROBLEM, QUEUED_FOR_SETUP, QUEUED_FOR_DELETE, TEARDOWN, DELETED } = PEERING_STATUS;
  if (expected === QUEUED_FOR_DELETE) return status === DELETED;
  return [QUEUED_FOR_SETUP, ENABLED, PROBLEM].includes(expected) && [ENABLED, PROBLEM, TEARDOWN].includes(status);
}

// Parse BIRD LG "since" field which may contain trailing info text
// e.g. "2026-08-24 17:18:08 Established" or "17:18:08.962 Established"
function parseLgSinceAndInfo(rawSince, rawInfo) {
  let since = "";
  let info = typeof rawInfo === "string" ? rawInfo.trim() : "";
  if (typeof rawSince === "string" && rawSince.trim()) {
    const trimmed = rawSince.trim();
    const isoLong = trimmed.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:\s+(.*))?$/);
    if (isoLong) {
      since = isoLong[1];
      if (!info && isoLong[2]) info = isoLong[2].trim();
    } else {
      const parts = trimmed.split(/\s+/);
      since = parts[0] || "";
      const rest = parts.slice(1).join(" ").trim();
      if (!info && rest) info = rest;
    }
  }
  return { since, info };
}

async function report(c, router) {
  const { metrics } = c.var.body || {};
  if (!metrics || !Array.isArray(metrics)) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }

  const maxRecordsToKeep =
    c.var.app.settings.metricSettings.maxRecordsToKeep || 288;
  const lockTimeout =
    c.var.app.settings.metricSettings.redisLockTimeoutMs || 10000; // 10 seconds

  try {
    const enumMap = new Map();
    const redis = c.var.app.redis.getInstance();

    // Filter out malformed metrics without UUID
    const validMetrics = metrics.filter(
      (metric) => metric && typeof metric === "object" && metric.uuid
    );

    // Fetch BGP state enrichment from agent's /lg/protocols BEFORE persisting so
    // fresh state is written atomically under lock and never frozen by stale cache.
    const protoMap = new Map();
    const needsBgpEnrichment = validMetrics.some(
      (m) => Array.isArray(m.bgp) && m.bgp.some((b) => !b.state && !b.info)
    );
    if (needsBgpEnrichment) {
      try {
        const [cbUrl] = await getRouterCbParams(c, router, null, false);
        if (cbUrl) {
          const resp = await c.var.app.fetch.get(
            `${cbUrl}/lg/protocols`,
            "json"
          );
          const protocols =
            resp?.status === 200
              ? resp.data?.data?.protocols || resp.data?.protocols || []
              : [];
          if (Array.isArray(protocols)) {
            for (const p of protocols) {
              if (p && p.name) protoMap.set(p.name, p);
            }
          }
        }
      } catch (enrichErr) {
        c.var.app.logger
          .getLogger("fetch")
          .error(`BGP state enrichment failed for router ${router}: ${enrichErr}`);
      }
    }

    // Process metrics in batches using Promise.allSettled
    const BATCH_SIZE = 10; // Process 10 metrics concurrently per batch
    const allMetricResults = [];

    for (let i = 0; i < validMetrics.length; i += BATCH_SIZE) {
      const batch = validMetrics.slice(i, i + BATCH_SIZE);
      const batchPromises = batch.map(async (metric) => {
        const lockKey = `lock:${metric.uuid}`;
        const lockToken = randomUUID();
        const sessionKey = `session:${metric.uuid}`;

        // Try to acquire lock with 10s timeout
        try {
          const lockAcquired = await redis.set(
            lockKey,
            lockToken,
            "PX",
            lockTimeout,
            "NX"
          );
          if (!lockAcquired) {
            c.var.app.logger
              .getLogger("app")
              .warn(
                `Failed to acquire lock for session ${metric.uuid}, skipping`
              );
            return {
              status: "skipped",
              uuid: metric.uuid,
              reason: "lock_failed",
            };
          }
        } catch (error) {
          c.var.app.logger
            .getLogger("app")
            .error(`Error acquiring lock for session ${metric.uuid}: ${error}`);
          return { status: "rejected", uuid: metric.uuid, error };
        }

        try {
          // Get existing data from Redis
          const existingData = await c.var.app.redis.getData(sessionKey);

          const resolvedBgpEntries = Array.isArray(metric.bgp)
            ? metric.bgp.map((entry) => {
                const existingBgp =
                  existingData?.bgp?.find((e) => e.name === entry.name) || {};
                const hasFreshAgentState = Boolean(entry.state || entry.info);
                let resolvedState = entry.state || "";
                let resolvedInfo = entry.info || "";
                let resolvedSince = entry.since || "";

                if (!hasFreshAgentState) {
                  const proto = protoMap.get(entry.name);
                  if (proto) {
                    resolvedState = proto.state || "";
                    const parsed = parseLgSinceAndInfo(proto.since, proto.info);
                    resolvedSince = parsed.since;
                    resolvedInfo = parsed.info;
                  } else {
                    // Only fall back to cached values if neither agent nor LG provided state
                    resolvedState = existingBgp.state || "";
                    resolvedInfo = existingBgp.info || "";
                    resolvedSince = existingBgp.since || "";
                  }
                }

                return {
                  name: entry.name || "",
                  state: resolvedState,
                  info: resolvedInfo,
                  type: entry.type || "",
                  since: resolvedSince,
                  routes: {
                    ipv4: {
                      imported: {
                        current: entry.routes?.ipv4?.imported?.current || 0,
                        metric:
                          entry.type === "ipv6"
                            ? []
                            : appendToMetricArray(
                                maxRecordsToKeep,
                                existingBgp.routes?.ipv4?.imported?.metric || [],
                                metric.timestamp,
                                entry.routes?.ipv4?.imported?.current || 0
                              ),
                      },
                      exported: {
                        current: entry.routes?.ipv4?.exported?.current || 0,
                        metric:
                          entry.type === "ipv6"
                            ? []
                            : appendToMetricArray(
                                maxRecordsToKeep,
                                existingBgp.routes?.ipv4?.exported?.metric || [],
                                metric.timestamp,
                                entry.routes?.ipv4?.exported?.current || 0
                              ),
                      },
                    },
                    ipv6: {
                      imported: {
                        current: entry.routes?.ipv6?.imported?.current || 0,
                        metric:
                          entry.type === "ipv4"
                            ? []
                            : appendToMetricArray(
                                maxRecordsToKeep,
                                existingBgp.routes?.ipv6?.imported?.metric || [],
                                metric.timestamp,
                                entry.routes?.ipv6?.imported?.current || 0
                              ),
                      },
                      exported: {
                        current: entry.routes?.ipv6?.exported?.current || 0,
                        metric:
                          entry.type === "ipv4"
                            ? []
                            : appendToMetricArray(
                                maxRecordsToKeep,
                                existingBgp.routes?.ipv6?.exported?.metric || [],
                                metric.timestamp,
                                entry.routes?.ipv6?.exported?.current || 0
                              ),
                      },
                    },
                  },
                };
              })
            : undefined;

          // Build new metric entry with current values only from client
          const newMetricData = {
            uuid: metric.uuid || "",
            asn: metric.asn || 0,
            timestamp: metric.timestamp || 0,
            router: router || "",
            bgp: resolvedBgpEntries,
            interface: {
              ipv4: metric.interface?.ipv4 || "",
              ipv6: metric.interface?.ipv6 || "",
              ipv6LinkLocal: metric.interface?.ipv6LinkLocal || "",
              mac: metric.interface?.mac || "",
              mtu: metric.interface?.mtu || 0,
              status: metric.interface?.status || "",
              traffic: {
                total: [
                  metric.interface?.traffic?.total?.[0] || 0, // Tx
                  metric.interface?.traffic?.total?.[1] || 0, // Rx
                ],
                current: [
                  metric.interface?.traffic?.current?.[0] || 0, // Tx
                  metric.interface?.traffic?.current?.[1] || 0, // Rx
                ],
                metric: appendToTrafficMetricArray(
                  maxRecordsToKeep,
                  existingData?.interface?.traffic?.metric || [],
                  metric.timestamp,
                  metric.interface?.traffic?.current?.[0] || 0, // Tx
                  metric.interface?.traffic?.current?.[1] || 0 // Rx
                ),
              },
            },
            rtt: {
              current: metric.rtt?.current || 0,
              loss: metric.rtt?.loss || 0.0,
              metric: appendToMetricArray(
                maxRecordsToKeep,
                existingData?.rtt?.metric || [],
                metric.timestamp,
                metric.rtt?.current || 0
              ),
            },
          };

          // Save updated data back to Redis
          const success = await c.var.app.redis.setData(
            sessionKey,
            newMetricData
          );
          if (!success) {
            c.var.app.logger
              .getLogger("app")
              .error(`Failed to save session data for ${metric.uuid}`);
          }

          // Collect enum data for this ASN using resolved/enriched BGP state
          if (!enumMap.has(metric.asn)) enumMap.set(metric.asn, {});
          const asnPeers = enumMap.get(metric.asn);
          if (asnPeers) {
            asnPeers[metric.uuid] =
              resolvedBgpEntries?.map((entry) => ({
                name: entry.name,
                state: entry.state,
                info: entry.info,
                type: entry.type,
                since: entry.since,
              })) || [];
          }

          return { status: "fulfilled", uuid: metric.uuid };
        } finally {
          // Release lock only if we still own it
          await c.var.app.redis.releaseLock(lockKey, lockToken);
        }
      });

      const batchResults = await Promise.allSettled(batchPromises);
      allMetricResults.push(...batchResults);
    }

    // Log any failures
    allMetricResults.forEach((result, index) => {
      if (result.status === "rejected") {
        const metric = validMetrics[index];
        c.var.app.logger
          .getLogger("app")
          .error(
            `Error processing metric for UUID ${metric?.uuid}: ${result.reason}`
          );
      } else if (result.value.status === "rejected") {
        c.var.app.logger
          .getLogger("app")
          .error(
            `Error processing metric for UUID ${result.value.uuid}: ${result.value.error}`
          );
      } else if (result.value.status === "skipped") {
        c.var.app.logger
          .getLogger("app")
          .warn(
            `Skipped processing metric for UUID ${result.value.uuid}: ${result.value.reason}`
          );
      }
    });

    // Update enum data for each ASN atomically using mergeEnum (batched concurrent)
    if (enumMap.size > 0) {
      const enumEntries = Array.from(enumMap.entries());
      const allEnumResults = [];

      for (let i = 0; i < enumEntries.length; i += BATCH_SIZE) {
        const batch = enumEntries.slice(i, i + BATCH_SIZE);
        const batchPromises = batch.map(([asn, dict]) =>
          redis
            .mergeEnum(`enum:${asn}`, JSON.stringify(dict))
            .then(() => ({ status: "fulfilled", asn }))
            .catch((error) => ({ status: "rejected", asn, error }))
        );

        const batchResults = await Promise.allSettled(batchPromises);
        allEnumResults.push(...batchResults);
      }

      // Log any failures
      allEnumResults.forEach((result, index) => {
        if (result.status === "rejected") {
          const asn = enumEntries[index][0];
          c.var.app.logger
            .getLogger("app")
            .error(`Error updating enum data for ASN ${asn}: ${result.reason}`);
        } else if (result.value.status === "rejected") {
          c.var.app.logger
            .getLogger("app")
            .error(
              `Error updating enum data for ASN ${result.value.asn}: ${result.value.error}`
            );
        }
      });
    }
  } catch (error) {
    c.var.app.logger
      .getLogger("app")
      .error(`Error importing report metrics: ${error}`);
    return makeResponse(c, RESPONSE_CODE.SERVER_ERROR);
  }
  return makeResponse(c, RESPONSE_CODE.OK);
}

// Helper function to append new metric data to existing metric array
function appendToMetricArray(
  maxRecordsToKeep,
  existingMetrics,
  timestamp,
  value
) {
  const newMetrics = [...existingMetrics];
  newMetrics.push([timestamp, value]);

  // Keep only last maxRecordsToKeep entries to prevent unlimited growth
  if (newMetrics.length > maxRecordsToKeep) {
    newMetrics.splice(0, newMetrics.length - maxRecordsToKeep);
  }

  return newMetrics;
}

// Helper function to append new traffic metric data to existing traffic metric array
function appendToTrafficMetricArray(
  maxRecordsToKeep,
  existingMetrics,
  timestamp,
  tx,
  rx
) {
  const newMetrics = [...existingMetrics];
  newMetrics.push([timestamp, tx, rx]);

  // Keep only last maxRecordsToKeep entries to prevent unlimited growth
  if (newMetrics.length > maxRecordsToKeep) {
    newMetrics.splice(0, newMetrics.length - maxRecordsToKeep);
  }

  return newMetrics;
}
