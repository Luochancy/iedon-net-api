/*
*******************************************************************
providers/openAuth/kioubitOpenAuthProvider.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { DefaultOpenAuthProvider } from "./defaultOpenAuthProvider.js";
import { readFile } from "fs";
import { createHash, createVerify } from "crypto";

export class KioubitOpenAuthProvider extends DefaultOpenAuthProvider {
  constructor(app, openAuthSettings) {
    super(app, openAuthSettings);

    this.isReady = false;
    readFile(this.openAuthSettings.publicKey, "utf8", (err, data) => {
      if (err) {
        this.logger.error(`Failed to read public key. ${err}`);
        return;
      }
      this.publicKey = data;
      this.isReady = true;
    });
  }

  async authenticate(data) {
    if (!data || typeof data !== "object") return false;
    const { params, signature } = data;
    if (
      !this.isReady ||
      !params ||
      typeof params !== "string" ||
      !signature ||
      typeof signature !== "string"
    ) {
      return false;
    }

    return await this.verifyAuthToken(signature, params);
  }

  async verifyAuthToken(signature, params) {
    try {
      // Decode parameters
      const paramBuffer = Buffer.from(params, "base64");
      const userData = JSON.parse(paramBuffer.toString("utf8"));

      // Verify timestamp
      const currentTime = Math.floor(Date.now() / 1000);
      const tokenTime = Number(userData.time);
      if (!Number.isFinite(tokenTime) || Math.abs(tokenTime - currentTime) > 60) {
        return false;
      }

      // Verify domain
      if (userData.domain !== this.openAuthSettings.myDomain) return false;

      // Create SHA-512 hash
      const verify = createVerify("SHA512");
      verify.update(params);
      verify.end();

      // Verify signature
      const isValid = verify.verify(
        this.publicKey,
        Buffer.from(signature, "base64")
      );
      if (!isValid) return false;

      if (!userData.asn) return false;

      // If authenticated user is not allowed to use external open auth, just refuse the request
      const notAllowed = Array.isArray(this.openAuthSettings.notAllowed)
        ? this.openAuthSettings.notAllowed
        : [];
      for (let i = 0; i < notAllowed.length; i++) {
        if (Number(notAllowed[i]) === Number(userData.asn)) return false;
      }

      // Enforce single-use replay protection within the validity window
      const redis = this.app?.redis?.getInstance?.();
      if (redis) {
        const replayHash = createHash("sha256")
          .update(params)
          .update(":")
          .update(signature)
          .digest("hex");
        const replayKey = `kioubit:nonce:${replayHash}`;
        const stored = await redis.set(replayKey, "1", "EX", 130, "NX");
        if (stored !== "OK") {
          this.logger.warn(
            `Rejected replayed Kioubit OpenAuth token for AS${userData.asn}.`
          );
          return false;
        }
      }

      return userData;
    } catch (error) {
      this.logger.error(`Failed to authenticate user. ${error}`);
      return false;
    }
  }
}
