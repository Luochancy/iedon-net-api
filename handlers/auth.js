/*
*******************************************************************
handlers/auth.js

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
  getRandomCode,
  getRandomBase64,
  getRandomOTP,
  bcryptCompare,
  ASN_MIN,
  ASN_MAX,
} from "../common/helper.js";
import { spawn } from "child_process";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "crypto";
import { writeFile, unlink } from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";

import * as openpgp from "openpgp";
import { sendAuthMail } from "./services/mailService.js";
import { queryAuthMethods, SupportedAuthType } from '../auth/registryCredentials.js';
import { allowsLegacyBearer, newOpaqueId } from '../auth/identityService.js';
import { establishBrowserSession, isBrowserOrigin } from '../auth/browserSession.js';

/*
    "REQUEST": {
        "action": "query"
        "asn": "4242422189"
    },
    
    "RESPONSE": {
        "person": "iEdon",
        "authState": "1a2b3c4d5e6f",
        "availableAuthMethods": [
            {
                id: 0,
                type: "mail",
                name: "xxx@localhost.localdomain"
            },
            {
                id: 1,
                type: "pgp-fingerprint",
                name: "FINGERPRINT"
            }
        ]
    },

    "REQUEST": {
        "action": "request",
        "authState": "1a2b3c4d5e6f",
        "authMethod": 0
    },

    "RESPONSE": {
        "authState": "6f5e4d3c2b1a",
        "authChallenge": "xxx@localhost.localdomain" | "encrypt this message with your key"
    },

    "REQUEST": {
        "action": "challenge"
        "authState": "6f5e4d3c2b1a",
        "data": "123456" | "====== PGP KEY ========"
    },

    "RESPONSE": {
        "authResult": true | false,
        "token": "ffffffffffffffffffffffffffffffffffff"
    }
*/

export default async function (c) {
  if (!allowsLegacyBearer(c.var.app)) return makeResponse(c, RESPONSE_CODE.NOT_FOUND);
  switch (c.var.body.action) {
    case "query": return query(c);
    case "request": return request(c);
    case "challenge": return challenge(c);
    default: return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }
}

export const nativeRoute = handler => c => isBrowserOrigin(c)
  ? handler(c, true)
  : makeResponse(c, RESPONSE_CODE.FORBIDDEN);

const AUTH_STATE_TTL_SECONDS = 600; // 10 minutes
const AUTH_STATE_MAX_ATTEMPTS = 5;
const AUTH_REQUEST_LIMIT_WINDOW_SECONDS = 600; // 10 minutes
const AUTH_REQUEST_LIMIT_MAX = 10;
const PASSWORD_FAIL_LIMIT_WINDOW_SECONDS = 900; // 15 minutes
const PASSWORD_FAIL_LIMIT_MAX = 10;

const handlePattern = /^[A-Za-z0-9_-]{43}$/;
const authStateKey = (stage, id) => `auth:native:${stage}:${createHash('sha256').update(id).digest('hex')}`;
const otpDigest = (c, id, code) => createHmac('sha256', c.var.app.settings.authHandler.stateSignSecret)
  .update(id).update(':').update(code).digest('hex');

function checkAsn(asn) {
  if (nullOrEmpty(asn)) return false;
  if (typeof asn === "boolean" || Array.isArray(asn)) return false;
  const trimmed = String(asn).trim();
  if (!/^\d+$/.test(trimmed)) return false;
  const _asn = Number(trimmed);
  if (!Number.isSafeInteger(_asn) || _asn <= ASN_MIN || _asn > ASN_MAX) return false;
  return true;
}

export async function query(c, browser = false) {
  if (!checkAsn(c.var.body.asn)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  const asn = String(Number(String(c.var.body.asn).trim()));
  const { person, availableAuthMethods, unavailable } = await queryAuthMethods(c.var.app, asn);
  if (unavailable) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
  const authState = newOpaqueId();
  if (!await c.var.app.redis.setDataEx(authStateKey('methods', authState), {
    asn, person, availableAuthMethods, browser,
  }, AUTH_STATE_TTL_SECONDS)) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
  return makeResponse(c, RESPONSE_CODE.OK, {
    person, authState,
    availableAuthMethods: browser ? availableAuthMethods.map(method => method.type === SupportedAuthType.EMAIL
      ? { ...method, data: method.data.replace(/^(.).*(@[^@]+)$/, '$1***$2') }
      : method) : availableAuthMethods,
  });
}

export async function request(c, browser = false) {
  const { authState: handle, authMethod: methodId } = c.var.body;
  if (typeof handle !== 'string' || !handlePattern.test(handle) || !Number.isInteger(methodId) || methodId < 0) {
    return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }
  const authState = await c.var.app.redis.getData(authStateKey('methods', handle));
  const authMethod = authState?.availableAuthMethods?.find(method => method.id === methodId);
  if (!authMethod || authState.browser !== browser) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  // Per-ASN request rate limiting to prevent unlimited stateId minting (password brute force / email bombing)
  if (
    authMethod.type === SupportedAuthType.PASSWORD ||
    authMethod.type === SupportedAuthType.EMAIL
  ) {
    const reqCount = await c.var.app.redis.incrWithExpire(
      `authreq:${authState.asn}:${authMethod.type}`,
      AUTH_REQUEST_LIMIT_WINDOW_SECONDS
    );
    if (reqCount === null || reqCount > AUTH_REQUEST_LIMIT_MAX) {
      c.var.app.logger
        .getLogger("auth")
        .warn(`AS${authState.asn} - Auth request rate limit exceeded for type ${authMethod.type}.`);
      return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    }
  }

  let authChallenge = "";
  let code = "";
  if (authMethod.type === SupportedAuthType.PASSWORD) {
    code = getRandomCode();
    authChallenge = authState.asn;
  } else if (authMethod.type === SupportedAuthType.EMAIL) {
    code = getRandomOTP();
    authChallenge = c.var.app.settings.mailSettings.senderEmailAddress;
  } else if (
    authMethod.type === SupportedAuthType.PGP_ASCII_ARMORED_CLEAR_SIGN
  ) {
    code = getRandomCode();
    authChallenge = code;
  } else if (authMethod.type === SupportedAuthType.SSH) {
    code = getRandomBase64(32);
    authChallenge = code;
  }

  const stateId = newOpaqueId();
  const stateKey = authStateKey(browser ? 'browser' : 'legacy', stateId);
  const stored = await c.var.app.redis.setDataEx(stateKey, {
    asn: authState.asn, person: authState.person, authMethod,
    code: authMethod.type === SupportedAuthType.EMAIL ? otpDigest(c, stateId, code) : code,
  }, AUTH_STATE_TTL_SECONDS);
  if (!stored) return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);

  // Send the mail only once the challenge is safely stored, otherwise the user
  // would receive a code that can never be redeemed.
  if (authMethod.type === SupportedAuthType.EMAIL) {
    const mailSent = await sendAuthMail(
      c,
      authMethod.data,
      authState.person || authState.asn,
      code
    );
    if (!mailSent) {
      await c.var.app.redis.deleteData(stateKey);
      c.var.app.logger
        .getLogger("auth")
        .error(`AS${authState.asn} - Failed to send authentication email.`);
      return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    }
  }

  return makeResponse(c, RESPONSE_CODE.OK, { authState: stateId, authChallenge });
}

export async function challenge(c, browser = false) {
  const { authState: handle, data: authData } = c.var.body;
  if (typeof handle !== 'string' || !handlePattern.test(handle)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  const stateKey = authStateKey(browser ? 'browser' : 'legacy', handle);
  const authState = await c.var.app.redis.consumeAuthState(stateKey, AUTH_STATE_MAX_ATTEMPTS);
  if (authState.status !== 'ok') return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  let authResult = false;
  let authMethod = '';
  const { type } = authState.authMethod;
  const { code } = authState;

  if (type === SupportedAuthType.PASSWORD) {
    authMethod = "password";
    if (nullOrEmpty(authData) || typeof authData !== "string")
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

    const pwFailKey = `authpwfail:${authState.asn}`;
    const attempts = await c.var.app.redis.incrWithExpire(pwFailKey, PASSWORD_FAIL_LIMIT_WINDOW_SECONDS);
    if (attempts === null || attempts > PASSWORD_FAIL_LIMIT_MAX) {
      c.var.app.logger.getLogger("auth").warn(
        `AS${authState.asn} - Password authentication temporarily locked due to repeated failures.`
      );
      return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    }

    const rawPassword = authData.trim();
    try {
      const hash = await c.var.app.models.peerPreferences.findOne({
        attributes: ["password"],
        where: {
          asn: Number(authState.asn),
        },
      });
      if (hash?.dataValues?.password && (await bcryptCompare(rawPassword, hash.dataValues.password))) {
        authResult = true;
        await c.var.app.redis.deleteData(pwFailKey);
      } else {
        c.var.app.logger.getLogger("auth").debug(
          `AS${authState.asn} - Password authentication rejected.`
        );
      }
    } catch (error) {
      c.var.app.logger.getLogger("app").error(error);
    }
  } else if (type === SupportedAuthType.EMAIL) {
    authMethod = "e-mail";
    if (nullOrEmpty(authData) || typeof authData !== "string")
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    // Strip spaces so codes copied in grouped form ("ABCD EFGH") still match
    const entered = authData.replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z0-9]{8}$/.test(entered)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    const provided = Buffer.from(otpDigest(c, handle, entered), 'hex');
    const expected = Buffer.from(code, 'hex');
    if (provided.length === expected.length && timingSafeEqual(provided, expected)) {
      authResult = true;
    } else {
      c.var.app.logger.getLogger("auth").debug(
        `AS${authState.asn} - Email verification code rejected.`
      );
    }
  } else if (type === SupportedAuthType.PGP_ASCII_ARMORED_CLEAR_SIGN) {
    authMethod = "pgp";
    if (
      !authData ||
      !authData.publicKey ||
      typeof authData.publicKey !== "string" ||
      !authData.signedMessage ||
      typeof authData.signedMessage !== "string"
    ) {
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
    }

    try {
      const publicKey = await openpgp.readKey({
        armoredKey: authData.publicKey.trim(),
      });
      if (
        publicKey.getFingerprint().toLowerCase() !==
        authState.authMethod.data.toLowerCase()
      )
        throw new Error("Invalid public key");

      const signedMessage = await openpgp.readCleartextMessage({
        cleartextMessage: authData.signedMessage.trim(),
      });
      const verification = await openpgp.verify({
        message: signedMessage,
        verificationKeys: publicKey,
      });
      if (!verification.signatures || verification.signatures.length === 0) {
        throw new Error("Missing PGP signature");
      }
      const verified = await verification.signatures[0].verified; // throws on invalid signature
      // Verify the challenge code against the cryptographically signed cleartext body ONLY
      if (verified && String(verification.data).trim() === code) {
        authResult = true;
      } else {
        c.var.app.logger.getLogger("auth").debug(
          `AS${authState.asn} - PGP signed payload did not match challenge.`
        );
      }
    } catch {
      c.var.app.logger.getLogger("auth").debug(
        `AS${authState.asn} - PGP signature verification rejected.`
      );
    }
  } else if (type === SupportedAuthType.SSH) {
    authMethod = "ssh";
    if (nullOrEmpty(authData) || typeof authData !== "string")
      return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

    const signature = authData.replace(/\r\n/g, "\n");
    const publicKey = authState.authMethod.data.trim(); // "ssh-ed25519 AAAA... comment"
    const challengeText = code; // code is the original Base64 challenge text
    const namespace = "peerhub"; // must match the namespace the client signs with (-n peerhub)
    const principal = "peer@dn42"; // arbitrary identity; only needs to match -I and the allowed_signers line

    // Write isolated temp files using CSPRNG UUID to eliminate concurrent collision/race
    const tmp = tmpdir();
    const uniq = randomUUID();
    const sigFile = join(tmp, `ssh_sig_${uniq}.sig`);
    const signersFile = join(tmp, `ssh_signers_${uniq}`);

    try {
      // ssh-keygen -Y verify expects an allowed_signers file: "<principal> <keytype> <base64key>".
      // Keep only the type + key fields so a trailing comment can't break the format.
      const [keyType, keyData] = publicKey.split(/\s+/);
      if (!keyType || !keyData) throw new Error("Invalid ssh public key format");
      const allowedSigners = `${principal} ${keyType} ${keyData}\n`;

      await writeFile(sigFile, signature, { encoding: "utf-8", mode: 0o600 });
      await writeFile(signersFile, allowedSigners, { encoding: "utf-8", mode: 0o600 });

      const sshKeygenPath = c.var.app.settings.authHandler.sshKeygenPath || "ssh-keygen";
      const verifyProc = spawn(sshKeygenPath, [
        "-Y", "verify",
        "-f", signersFile,
        "-I", principal,
        "-n", namespace,
        "-s", sigFile,
      ]);

      const output = await new Promise((resolve, reject) => {
        let stdout = "";
        let stderr = "";
        const timer = setTimeout(() => {
          verifyProc.kill("SIGKILL");
          reject(new Error("ssh-keygen verify timed out"));
        }, 5000);
        verifyProc.stdout.on("data", d => stdout += d);
        verifyProc.stderr.on("data", d => stderr += d);
        verifyProc.on("close", exitCode => { clearTimeout(timer); resolve({ code: exitCode, stdout, stderr }); });
        verifyProc.on("error", err => { clearTimeout(timer); reject(err); });
        // ssh-keygen -Y verify reads the signed message from stdin (no trailing newline, matching `echo -n`).
        verifyProc.stdin.write(challengeText);
        verifyProc.stdin.end();
      });

      if (output.code === 0) authResult = true;
      else c.var.app.logger.getLogger("auth").error(
        `SSH signature verify rejected for AS${authState.asn} (exit ${output.code}): ${
          [output.stderr.trim(), output.stdout.trim()].filter(Boolean).join(" | ") || "<no output>"
        }`
      );
    } catch (error) {
      c.var.app.logger.getLogger("auth").error(
        `SSH signature verify failed for AS${authState.asn}: ${error.stack || error.message}`
      );
    } finally {
      // Clean up temp files
      try { await unlink(sigFile); } catch {}
      try { await unlink(signersFile); } catch {}
    }
  }

  if (!authResult) return makeResponse(c, RESPONSE_CODE.OK, { authResult: false, token: '' });
  if (!await c.var.app.redis.deleteData(stateKey)) return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);

  const { asn, person } = authState;
  if (browser) {
    const activeAsn = Number(asn);
    const profile = { person };
    if (type === SupportedAuthType.EMAIL) profile.email = authState.authMethod.data;
    const identity = { kind: 'registry', asn: activeAsn, profile };
    const evidence = { type: authMethod, asn: activeAsn };
    if (!await establishBrowserSession(c, identity, evidence, [activeAsn], activeAsn)) {
      return makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
    }
    return makeResponse(c, RESPONSE_CODE.OK, { authResult: true });
  }
  const token = await c.var.app.token.generateToken({ asn, person });
  return token
    ? makeResponse(c, RESPONSE_CODE.OK, { authResult: true, token })
    : makeResponse(c, RESPONSE_CODE.SERVICE_UNAVAILABLE);
}
