/*
*******************************************************************
handlers/settings.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import { makeResponse, RESPONSE_CODE } from "../common/packet.js";
import { nullOrEmpty, bcryptGenSalt, bcryptGenHash } from "../common/helper.js";
import { hasStrongRegistryProof } from '../auth/identityService.js';

export default async function (c) {
  const action = c.var.body.action;
  switch (action) {
    case 'password': return await password(c);
    default: return makeResponse(c, RESPONSE_CODE.BAD_REQUEST);
  }
}

async function password(c) {
  if (!hasStrongRegistryProof(c.var.authSession)) return makeResponse(c, RESPONSE_CODE.FORBIDDEN);
  let success = false;
  try {

    let password = null;
    if (!nullOrEmpty(c.var.body.password) && typeof c.var.body.password === 'string') {
      const salt = await bcryptGenSalt();
      password = await bcryptGenHash(c.var.body.password.trim(), salt);
    }

    // Try insert new record
    try {

      await c.var.app.models.peerPreferences.create({
        asn: Number(c.var.state.asn),
        password
      });
      success = true;

    } catch (error) {
      // record exists, update it
      if (error.name === 'SequelizeUniqueConstraintError') {
        await c.var.app.models.peerPreferences.update({ password }, {
          where: {
            asn: Number(c.var.state.asn)
          }
        });
        success = true;
      } else {
        c.var.app.logger.getLogger('app').error(error);
      }
    }

  } catch (error) {
    c.var.app.logger.getLogger('app').error(error);
  }
  return makeResponse(c, RESPONSE_CODE.OK, { success });
}

