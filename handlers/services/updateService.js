/*
*******************************************************************
handlers/services/updateService.js

Copyright (C) 2026 Luochancy

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { createHash, randomUUID } from "crypto";
import { bcryptGenHash, bcryptGenSalt } from "../../common/helper.js";
import { RESPONSE_CODE } from "../../common/packet.js";
import { getRouterCbParams } from "./peeringService.js";

const DEFAULT_GITHUB_REPO = "Luochancy/peerapi-agent";
const DEFAULT_CHECK_INTERVAL_SEC = 1800;
const DEFAULT_MAX_BINARY_BYTES = 128 * 1024 * 1024; // 128 MiB
const RELAY_TOKEN_TTL_SEC = 180;
const AGENT_ONLINE_THRESHOLD_MS = 15 * 60 * 1000;
const CACHE_KEY_LATEST = "agent:latestRelease";

const TAG_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;
const REPO_REGEX = /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/;
const SHA256_REGEX = /^[0-9a-fA-F]{64}$/;
const RELAY_TOKEN_REGEX = /^[a-zA-Z0-9_-]{16,128}$/;
const ASSET_PREFIX = "peerapi-agent_";

export function getUpdateSettings(app) {
  const cfg = app?.settings?.agentUpdateSettings || {};
  const repo =
    typeof cfg.githubRepo === "string" && REPO_REGEX.test(cfg.githubRepo.trim())
      ? cfg.githubRepo.trim()
      : DEFAULT_GITHUB_REPO;

  const checkIntervalSec =
    Number.isFinite(Number(cfg.checkIntervalSec)) && Number(cfg.checkIntervalSec) >= 60
      ? Math.floor(Number(cfg.checkIntervalSec))
      : DEFAULT_CHECK_INTERVAL_SEC;

  const defaultDownloadMode =
    cfg.defaultDownloadMode === "relay" ? "relay" : "direct";

  const maxBinarySizeBytes =
    Number.isFinite(Number(cfg.maxBinarySizeBytes)) &&
    Number(cfg.maxBinarySizeBytes) > 0
      ? Math.floor(Number(cfg.maxBinarySizeBytes))
      : DEFAULT_MAX_BINARY_BYTES;

  return {
    enabled: cfg.enabled !== false,
    githubRepo: repo,
    githubToken: typeof cfg.githubToken === "string" ? cfg.githubToken.trim() : "",
    checkIntervalSec,
    defaultDownloadMode,
    downloadProxyPrefix:
      typeof cfg.downloadProxyPrefix === "string"
        ? cfg.downloadProxyPrefix.trim()
        : "",
    maxBinarySizeBytes,
  };
}

/**
 * Parse structured agent version metadata from heartbeat payload.
 * Falls back to parsing the legacy signature string:
 * "PeerHub-Agent/1.1.5 (4bbc8ae; linux; amd64; go1.24.0)"
 */
export function parseAgentVersionMeta(metric) {
  if (!metric || typeof metric !== "object") {
    return {
      version: "",
      commit: "",
      os: "",
      arch: "",
      remoteUpdateSupported: false,
      remoteUpdateEnabled: false,
    };
  }

  let version =
    typeof metric.agentVersion === "string" ? metric.agentVersion.trim() : "";
  let commit =
    typeof metric.agentCommit === "string" ? metric.agentCommit.trim() : "";
  let os = typeof metric.agentOs === "string" ? metric.agentOs.trim() : "";
  let arch = typeof metric.agentArch === "string" ? metric.agentArch.trim() : "";

  const sig = typeof metric.version === "string" ? metric.version.trim() : "";
  if (sig) {
    if (!version) {
      const verMatch = sig.match(/\/([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[^\s(]+)?)/);
      if (verMatch) version = verMatch[1];
    }
    const parenMatch = sig.match(/\(([^)]+)\)/);
    if (parenMatch) {
      const parts = parenMatch[1].split(";").map((s) => s.trim());
      if (!commit && parts[0]) commit = parts[0];
      if (!os && parts[1]) os = parts[1];
      if (!arch && parts[2]) arch = parts[2];
    }
  }

  const remoteUpdateSupported = typeof metric.remoteUpdateEnabled === "boolean";
  const remoteUpdateEnabled = metric.remoteUpdateEnabled === true;

  return {
    version,
    commit,
    os: os.toLowerCase(),
    arch: arch.toLowerCase(),
    remoteUpdateSupported,
    remoteUpdateEnabled,
  };
}

export function parseSha256Sums(text) {
  const map = new Map();
  if (typeof text !== "string") return map;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (match) {
      map.set(match[2].trim(), match[1].toLowerCase());
    }
  }
  return map;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

function buildGitHubHeaders(token, accept = "application/vnd.github+json") {
  const headers = {
    "User-Agent": "PeerHub-API",
    Accept: accept,
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export async function normalizeGitHubRelease(rawRelease, githubToken = "") {
  if (!rawRelease || typeof rawRelease !== "object") {
    throw new Error("Invalid GitHub release payload");
  }

  const rawAssets = Array.isArray(rawRelease.assets) ? rawRelease.assets : [];
  const assetByName = new Map();
  for (const a of rawAssets) {
    if (a && typeof a.name === "string" && typeof a.browser_download_url === "string") {
      assetByName.set(a.name, a);
    }
  }

  let version = "";
  let commit = "";
  let publishedAt = rawRelease.published_at || rawRelease.created_at || "";
  let hasManifest = false;
  const assets = {};

  // 1. Prefer manifest.json produced by CI
  const manifestAsset = assetByName.get("manifest.json");
  if (manifestAsset) {
    try {
      const resp = await fetchWithTimeout(
        manifestAsset.browser_download_url,
        { headers: buildGitHubHeaders(githubToken, "application/json") },
        15000
      );
      if (resp.ok) {
        const manifest = await resp.json();
        if (manifest && typeof manifest === "object") {
          hasManifest = true;
          if (typeof manifest.version === "string") version = manifest.version.trim();
          if (typeof manifest.commit === "string") commit = manifest.commit.trim();
          if (typeof manifest.publishedAt === "string" && manifest.publishedAt) {
            publishedAt = manifest.publishedAt;
          }
          if (manifest.assets && typeof manifest.assets === "object") {
            for (const [platformKey, entry] of Object.entries(manifest.assets)) {
              if (!entry || typeof entry !== "object" || typeof entry.name !== "string") {
                continue;
              }
              const ghAsset = assetByName.get(entry.name);
              assets[platformKey] = {
                name: entry.name,
                sha256:
                  typeof entry.sha256 === "string" && SHA256_REGEX.test(entry.sha256)
                    ? entry.sha256.toLowerCase()
                    : "",
                size: Number(entry.size) || Number(ghAsset?.size) || 0,
                downloadUrl: ghAsset?.browser_download_url || "",
              };
            }
          }
        }
      }
    } catch {
      // Fall back to SHA256SUMS.txt + release asset metadata below
    }
  }

  // 2. Fallback: parse SHA256SUMS.txt and release binary assets directly
  if (Object.keys(assets).length === 0) {
    let checksums = new Map();
    const sumsAsset = assetByName.get("SHA256SUMS.txt");
    if (sumsAsset) {
      try {
        const resp = await fetchWithTimeout(
          sumsAsset.browser_download_url,
          { headers: buildGitHubHeaders(githubToken, "text/plain") },
          15000
        );
        if (resp.ok) {
          checksums = parseSha256Sums(await resp.text());
        }
      } catch {
        // Checksums unavailable
      }
    }

    for (const a of rawAssets) {
      if (!a?.name?.startsWith(ASSET_PREFIX)) continue;
      const platformKey = a.name.slice(ASSET_PREFIX.length);
      if (!platformKey || platformKey.includes("/")) continue;
      assets[platformKey] = {
        name: a.name,
        sha256: checksums.get(a.name) || "",
        size: Number(a.size) || 0,
        downloadUrl: a.browser_download_url || "",
      };
    }
  }

  if (!commit && typeof rawRelease.target_commitish === "string") {
    const tc = rawRelease.target_commitish.trim();
    if (/^[0-9a-fA-F]{7,40}$/.test(tc)) {
      commit = tc.slice(0, 7).toLowerCase();
    }
  }

  return {
    tag: String(rawRelease.tag_name || ""),
    name: String(rawRelease.name || rawRelease.tag_name || ""),
    version,
    commit,
    publishedAt,
    htmlUrl: String(rawRelease.html_url || ""),
    prerelease: Boolean(rawRelease.prerelease),
    hasManifest,
    assets,
    checkedAt: Date.now(),
  };
}

export async function getLatestAgentRelease(c, force = false) {
  const settings = getUpdateSettings(c.var.app);
  if (!settings.enabled) {
    return null;
  }

  if (!force) {
    try {
      const cached = await c.var.app.redis.getData(CACHE_KEY_LATEST);
      if (cached && typeof cached === "object" && cached.tag) {
        return cached;
      }
    } catch {
      // Cache miss / Redis transient issue
    }
  }

  const url = `https://api.github.com/repos/${settings.githubRepo}/releases/latest`;
  const resp = await fetchWithTimeout(
    url,
    { headers: buildGitHubHeaders(settings.githubToken) },
    15000
  );
  if (!resp.ok) {
    throw new Error(`GitHub API returned HTTP ${resp.status} for latest release`);
  }
  const raw = await resp.json();
  const normalized = await normalizeGitHubRelease(raw, settings.githubToken);

  try {
    await c.var.app.redis.setDataEx(
      CACHE_KEY_LATEST,
      normalized,
      settings.checkIntervalSec
    );
  } catch (err) {
    c.var.app.logger?.getLogger("app")?.warn(`Failed to cache agent release metadata: ${err}`);
  }

  return normalized;
}

export async function getAgentReleaseByTag(c, tag) {
  const settings = getUpdateSettings(c.var.app);
  if (!TAG_REGEX.test(tag)) {
    throw new Error("Invalid release tag");
  }

  const latest = await getLatestAgentRelease(c, false).catch(() => null);
  if (latest && latest.tag === tag) {
    return latest;
  }

  const url = `https://api.github.com/repos/${settings.githubRepo}/releases/tags/${encodeURIComponent(tag)}`;
  const resp = await fetchWithTimeout(
    url,
    { headers: buildGitHubHeaders(settings.githubToken) },
    15000
  );
  if (!resp.ok) {
    throw new Error(`GitHub API returned HTTP ${resp.status} for tag ${tag}`);
  }
  const raw = await resp.json();
  return await normalizeGitHubRelease(raw, settings.githubToken);
}

export function computeNodeUpdateStatus(metric, latestRelease) {
  const meta = parseAgentVersionMeta(metric);
  const online = Boolean(
    metric &&
      typeof metric.uptime === "number" &&
      metric.uptime > 0 &&
      (!(typeof metric.timestamp === "number" && metric.timestamp > 0) ||
        Date.now() - metric.timestamp < AGENT_ONLINE_THRESHOLD_MS)
  );

  const platformKey = meta.os && meta.arch ? `${meta.os}_${meta.arch}` : "";
  const matchedAsset =
    platformKey && latestRelease?.assets ? latestRelease.assets[platformKey] || null : null;

  const assetAvailable = Boolean(
    matchedAsset &&
      typeof matchedAsset.downloadUrl === "string" &&
      matchedAsset.downloadUrl.length > 0 &&
      typeof matchedAsset.sha256 === "string" &&
      SHA256_REGEX.test(matchedAsset.sha256)
  );

  let updateAvailable = false;
  if (latestRelease && metric) {
    const latestCommit = (latestRelease.commit || "").trim().toLowerCase();
    const curCommit = (meta.commit || "").trim().toLowerCase();

    if (latestCommit) {
      if (!curCommit || curCommit === "unknown") {
        updateAvailable = true;
      } else {
        const cmpLen = Math.min(7, latestCommit.length, curCommit.length);
        updateAvailable = curCommit.slice(0, cmpLen) !== latestCommit.slice(0, cmpLen);
      }
    } else if (latestRelease.version && meta.version) {
      updateAvailable = meta.version !== latestRelease.version;
    } else if (!meta.remoteUpdateSupported) {
      updateAvailable = true;
    }
  }

  return {
    currentVersion: meta.version,
    currentCommit: meta.commit || "unknown",
    os: meta.os,
    arch: meta.arch,
    online,
    remoteUpdateSupported: meta.remoteUpdateSupported,
    remoteUpdateEnabled: meta.remoteUpdateEnabled,
    updateAvailable,
    assetAvailable,
    targetAssetName: matchedAsset?.name || "",
    targetSize: matchedAsset?.size || 0,
  };
}

export async function triggerAgentRemoteUpdate(c, routerUuid, options = {}) {
  const settings = getUpdateSettings(c.var.app);
  if (!settings.enabled) {
    return {
      ok: false,
      code: RESPONSE_CODE.SERVICE_UNAVAILABLE,
      message: "Agent remote update is disabled in API configuration",
    };
  }

  const [cbUrl, agentSecret] = await getRouterCbParams(c, routerUuid, null, false);
  if (!cbUrl || !agentSecret) {
    return {
      ok: false,
      code: RESPONSE_CODE.ROUTER_NOT_AVAILABLE,
      message: "Router not found or callback credentials missing",
    };
  }

  const metric = await c.var.app.redis.getData(`router:${routerUuid}`);
  if (!metric || typeof metric !== "object") {
    return {
      ok: false,
      code: RESPONSE_CODE.ROUTER_NOT_AVAILABLE,
      message: "Router has no active heartbeat data",
    };
  }

  const meta = parseAgentVersionMeta(metric);
  if (!meta.os || !meta.arch) {
    return {
      ok: false,
      code: RESPONSE_CODE.BAD_REQUEST,
      message: "Cannot determine agent OS/architecture from heartbeat",
    };
  }

  if (meta.remoteUpdateSupported && !meta.remoteUpdateEnabled) {
    return {
      ok: false,
      code: RESPONSE_CODE.BAD_REQUEST,
      message: "Remote update is disabled in this agent's config.toml",
    };
  }

  const requestedTag = typeof options.tag === "string" ? options.tag.trim() : "";
  let release;
  try {
    release = requestedTag
      ? await getAgentReleaseByTag(c, requestedTag)
      : await getLatestAgentRelease(c, true);
  } catch (error) {
    return {
      ok: false,
      code: RESPONSE_CODE.SERVER_ERROR,
      message: `Failed to fetch release metadata: ${error.message}`,
    };
  }

  const platformKey = `${meta.os}_${meta.arch}`;
  const matchedAsset = release?.assets?.[platformKey];
  if (!matchedAsset || !matchedAsset.downloadUrl) {
    return {
      ok: false,
      code: RESPONSE_CODE.NOT_FOUND,
      message: `No release binary available for platform ${platformKey}`,
    };
  }
  if (!SHA256_REGEX.test(matchedAsset.sha256 || "")) {
    return {
      ok: false,
      code: RESPONSE_CODE.BAD_REQUEST,
      message: `Release ${release.tag} is missing SHA-256 checksum metadata; re-run CI to publish manifest.json/SHA256SUMS.txt`,
    };
  }

  const effectiveMode =
    options.mode === "relay" || options.mode === "direct"
      ? options.mode
      : settings.defaultDownloadMode;

  const payload = {
    tag: release.tag,
    version: release.version || "",
    commit: release.commit || "",
    sha256: matchedAsset.sha256,
    mode: effectiveMode,
  };

  let relayToken = "";
  if (effectiveMode === "relay") {
    relayToken = randomUUID().replace(/-/g, "");
    const stored = await c.var.app.redis.setDataEx(
      `update:relay:${relayToken}`,
      {
        router: routerUuid,
        tag: release.tag,
        assetName: matchedAsset.name,
        downloadUrl: matchedAsset.downloadUrl,
        sha256: matchedAsset.sha256,
      },
      RELAY_TOKEN_TTL_SEC
    );
    if (!stored) {
      return {
        ok: false,
        code: RESPONSE_CODE.SERVER_ERROR,
        message: "Failed to persist relay download token",
      };
    }
    payload.relayToken = relayToken;
  } else if (settings.downloadProxyPrefix) {
    const prefix = settings.downloadProxyPrefix.endsWith("/")
      ? settings.downloadProxyPrefix
      : `${settings.downloadProxyPrefix}/`;
    payload.downloadUrl = `${prefix}${matchedAsset.downloadUrl}`;
  }

  try {
    const token = await bcryptGenHash(
      `${agentSecret}${routerUuid}`,
      await bcryptGenSalt()
    );
    const resp = await c.var.app.fetch.post(
      `${cbUrl}/update`,
      JSON.stringify(payload),
      "json",
      {
        timeout: 120000,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
      }
    );

    if (resp && resp.status === 200 && resp.data?.code === 0) {
      return {
        ok: true,
        data: {
          ...(resp.data.data || {}),
          tag: release.tag,
          version: release.version || "",
          commit: release.commit || "",
          mode: effectiveMode,
        },
      };
    }

    if (relayToken) {
      await c.var.app.redis.deleteData(`update:relay:${relayToken}`).catch(() => {});
    }

    const agentMessage =
      resp?.data?.message ||
      (resp?.status === 404
        ? "Agent does not support /update yet (manual upgrade required once)"
        : `Agent returned HTTP ${resp?.status || "error"}`);

    return {
      ok: false,
      code: RESPONSE_CODE.ROUTER_OPERATION_FAILED,
      message: agentMessage,
    };
  } catch (error) {
    if (relayToken) {
      await c.var.app.redis.deleteData(`update:relay:${relayToken}`).catch(() => {});
    }
    c.var.app.logger
      ?.getLogger("app")
      ?.error(`Remote update failed for router ${routerUuid}: ${error}`);
    return {
      ok: false,
      code: RESPONSE_CODE.ROUTER_OPERATION_FAILED,
      message: `Failed to reach agent for update: ${error.message || error}`,
    };
  }
}

export async function handleAgentRelayBinaryDownload(c, routerUuid) {
  const settings = getUpdateSettings(c.var.app);
  if (!settings.enabled) {
    return c.text("Agent update relay disabled", 503);
  }

  const token = c.req.query("token") || "";
  if (!RELAY_TOKEN_REGEX.test(token)) {
    return c.text("Invalid relay token", 400);
  }

  const redisKey = `update:relay:${token}`;
  const entry = await c.var.app.redis.getData(redisKey);
  if (!entry || entry.router !== routerUuid || !entry.downloadUrl || !SHA256_REGEX.test(entry.sha256 || "")) {
    return c.text("Relay token not found or expired", 404);
  }

  // Single-use token consumption
  await c.var.app.redis.deleteData(redisKey).catch(() => {});

  try {
    const upstream = await fetchWithTimeout(
      entry.downloadUrl,
      {
        headers: buildGitHubHeaders(settings.githubToken, "application/octet-stream"),
        redirect: "follow",
      },
      90000
    );
    if (!upstream.ok || !upstream.body) {
      return c.text(`Upstream download failed with HTTP ${upstream.status}`, 502);
    }

    const chunks = [];
    let totalBytes = 0;
    const hasher = createHash("sha256");

    const reader = upstream.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > settings.maxBinarySizeBytes) {
        await reader.cancel().catch(() => {});
        return c.text("Binary exceeds configured maximum size", 502);
      }
      hasher.update(value);
      chunks.push(value);
    }

    const actualSha256 = hasher.digest("hex");
    if (actualSha256.toLowerCase() !== entry.sha256.toLowerCase()) {
      c.var.app.logger
        ?.getLogger("app")
        ?.error(
          `Relay SHA-256 mismatch for ${entry.assetName}: expected ${entry.sha256}, got ${actualSha256}`
        );
      return c.text("Upstream binary checksum verification failed", 502);
    }

    const merged = Buffer.concat(chunks, totalBytes);
    return new Response(merged, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(merged.byteLength),
        "X-Content-SHA256": actualSha256,
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    c.var.app.logger
      ?.getLogger("app")
      ?.error(`Failed to relay update binary for router ${routerUuid}: ${error}`);
    return c.text("Failed to relay update binary", 502);
  }
}
