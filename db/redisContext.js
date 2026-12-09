/*
*******************************************************************
db/redisContext.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import Redis from "ioredis";

export async function useRedisContext(app, redisSettings) {
  const dbLogger = app.logger.getLogger("database");
  redisSettings.driver.lazyConnect = true;
  const redis = new Redis(redisSettings.driver);
  redis.on("error", (err) => {
    dbLogger.error(err);
  });
  await redis.connect();

  // Atomically consume one verification attempt of a pending auth state.
  // Returns {status:'missing'} when the state expired or was already used,
  // {status:'locked'} once the attempt budget is exhausted (state is dropped),
  // otherwise {status:'ok', ...state}. Keeps the original TTL so a wrong guess
  // never extends the window.
  redis.defineCommand("consumeAuthState", {
    numberOfKeys: 1,
    lua: `
      local raw = redis.call('GET', KEYS[1])
      if not raw then
        return cjson.encode({ status = 'missing' })
      end

      local data = cjson.decode(raw)
      data.attempts = (data.attempts or 0) + 1

      if data.attempts > tonumber(ARGV[1]) then
        return cjson.encode({ status = 'locked' })
      end

      redis.call('SET', KEYS[1], cjson.encode(data), 'KEEPTTL')
      data.status = 'ok'
      return cjson.encode(data)
    `,
  });

  redis.defineCommand("takeBoundAuthState", {
    numberOfKeys: 1,
    lua: `
      local raw = redis.call('GET', KEYS[1])
      if not raw or cjson.decode(raw).binding ~= ARGV[1] then
        return nil
      end
      redis.call('DEL', KEYS[1])
      return raw
    `,
  });

  redis.defineCommand("readAuthSession", {
    numberOfKeys: 1,
    lua: `
      local raw = redis.call('GET', KEYS[1])
      if not raw then return nil end
      local lifetime = cjson.decode(raw).expiresAt - tonumber(ARGV[1])
      if lifetime <= 0 then
        redis.call('DEL', KEYS[1])
        return nil
      end
      local idle = math.min(lifetime, tonumber(ARGV[2]))
      if redis.call('PTTL', KEYS[1]) < (idle - 60) * 1000 then
        redis.call('EXPIRE', KEYS[1], idle)
      end
      return raw
    `,
  });

  redis.defineCommand("selectAuthSessionAsn", {
    numberOfKeys: 1,
    lua: `
      local raw = redis.call('GET', KEYS[1])
      if not raw then return nil end
      local session = cjson.decode(raw)
      if session.version ~= tonumber(ARGV[1]) or session.expiresAt <= tonumber(ARGV[3]) then
        return nil
      end
      local target = tonumber(ARGV[2])
      for _, asn in ipairs(session.asns) do
        if asn == target then
          session.activeAsn = target
          session.version = session.version + 1
          local updated = cjson.encode(session)
          redis.call('SET', KEYS[1], updated, 'KEEPTTL')
          return updated
        end
      end
      return nil
    `,
  });

  // Define custom command for merging enum data atomically
  redis.defineCommand("mergeEnum", {
    numberOfKeys: 1,
    lua: `
      local key = KEYS[1]
      local newData = cjson.decode(ARGV[1])
      local existing = redis.call('GET', key)
      local merged = {}
      
      if existing then
        merged = cjson.decode(existing)
      end
      
      for uuid, peers in pairs(newData) do
        merged[uuid] = peers
      end
      
      return redis.call('SET', key, cjson.encode(merged))
    `,
  });

  // Atomically remove a single session UUID from an ASN enum entry
  redis.defineCommand("removeEnumSession", {
    numberOfKeys: 1,
    lua: `
      local key = KEYS[1]
      local uuid = ARGV[1]
      local existing = redis.call('GET', key)
      if not existing then
        return 0
      end
      local data = cjson.decode(existing)
      if data[uuid] == nil then
        return 0
      end
      data[uuid] = nil
      if next(data) == nil then
        redis.call('DEL', key)
      else
        redis.call('SET', key, cjson.encode(data))
      end
      return 1
    `,
  });

  // Atomically release a lock only if the token matches
  redis.defineCommand("releaseLock", {
    numberOfKeys: 1,
    lua: `
      if redis.call('GET', KEYS[1]) == ARGV[1] then
        return redis.call('DEL', KEYS[1])
      end
      return 0
    `,
  });

  // Atomically increment a rate-limit counter with TTL on first hit
  redis.defineCommand("incrWithExpire", {
    numberOfKeys: 1,
    lua: `
      local count = redis.call('INCR', KEYS[1])
      if count == 1 then
        redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
      end
      return count
    `,
  });

  function logRedisFailure(message, key, error) {
    if (key.startsWith('auth:') || key.startsWith('authreq:') || key.startsWith('authpwfail:')) {
      dbLogger.error(`${message} authentication state.`);
    } else {
      dbLogger.error(`${message} redis key ${key}:`, error);
    }
  }

  async function authStorage(command, ...args) {
    try {
      return await redis[command](...args);
    } catch {
      throw new Error('Authentication storage unavailable');
    }
  }

  app.redis = {
    setData: async (key, data) => {
      try {
        return await redis.set(
          key,
          JSON.stringify(data)
        ) === "OK";
      } catch (err) {
        logRedisFailure('Error writing', key, err);
        return false;
      }
    },
    setDataEx: async (key, data, ttlSeconds) => {
      try {
        return await redis.set(
          key,
          JSON.stringify(data),
          "EX",
          ttlSeconds
        ) === "OK";
      } catch (err) {
        logRedisFailure('Error writing', key, err);
        return false;
      }
    },
    getData: async (key) => {
      try {
        const result = await redis.get(key);
        return result ? JSON.parse(result) : null;
      } catch (err) {
        logRedisFailure('Error reading', key, err);
        return null;
      }
    },
    consumeAuthState: async (key, maxAttempts) => {
      try {
        const result = await redis.consumeAuthState(key, maxAttempts);
        return result ? JSON.parse(result) : { status: "missing" };
      } catch (err) {
        logRedisFailure('Error consuming', key, err);
        // Fail closed: a redis error must never be treated as a passed check.
        return { status: "error" };
      }
    },
    takeBoundAuthState: async (key, binding) => {
      const result = await authStorage('takeBoundAuthState', key, binding);
      return result ? JSON.parse(result) : null;
    },
    readAuthSession: async (key, now, idle) => {
      const result = await authStorage('readAuthSession', key, now, idle);
      return result ? JSON.parse(result) : null;
    },
    selectAuthSessionAsn: async (key, version, asn, now) => {
      const result = await authStorage('selectAuthSessionAsn', key, version, asn, now);
      return result ? JSON.parse(result) : null;
    },
    revokeAuthSession: key => authStorage('del', key),
    deleteData: async (key) => {
      try {
        return await redis.del(key) > 0;
      } catch (err) {
        logRedisFailure('Error deleting', key, err);
        return false;
      }
    },
    removeEnumSession: async (key, sessionUuid) => {
      try {
        return (await redis.removeEnumSession(key, sessionUuid)) > 0;
      } catch (err) {
        dbLogger.error(`Error removing session ${sessionUuid} from ${key}:`, err);
        return false;
      }
    },
    releaseLock: async (key, token) => {
      try {
        return (await redis.releaseLock(key, token)) > 0;
      } catch (err) {
        dbLogger.error(`Error releasing lock for key ${key}:`, err);
        return false;
      }
    },
    incrWithExpire: async (key, ttlSeconds) => {
      try {
        return Number(await redis.incrWithExpire(key, ttlSeconds));
      } catch (err) {
        logRedisFailure('Error incrementing', key, err);
        return null;
      }
    },
    getInstance: () => redis,
  };
}
