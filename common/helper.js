/*
*******************************************************************
common/helper.js

Copyright (C) 2024 iEdon
Copyright (C) 2026 Luochancy

This file is part of a project derived from iedon-net-api.
Modified by Luochancy on 2026-06.

Licensed under the GNU General Public License v3.0.
See the LICENSE file in the project root for details.
*******************************************************************
*/
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';

export function nullOrEmpty(obj) { return obj === undefined || obj === null || obj === ''; }

export function signAsync(obj, secret, options) {
  return new Promise((resolve, reject) =>
    jwt.sign(obj, secret, options, (error, token) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(token);
    })
  );
}

export function verifyAsync(token, secret, options) {
  const verifyOptions = options ? { ...options } : undefined;
  if (verifyOptions && verifyOptions.algorithm && !verifyOptions.algorithms) {
    verifyOptions.algorithms = [verifyOptions.algorithm];
  }
  return new Promise((resolve, reject) =>
    jwt.verify(token, secret, verifyOptions, (error, decoded) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(decoded);
    })
  );
}

export function getRandomCode() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return `DN42_VERIFICATION_${Buffer.from(bytes).toString('hex')}`;
}

export function getRandomBase64(len = 32) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return Buffer.from(bytes).toString('base64');
}

const OTP_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function getRandomOTP(len = 8) {
  const chars = [];
  const randomValues = new Uint8Array(len);
  crypto.getRandomValues(randomValues);
  for (let i = 0; i < len; i++) {
    chars.push(OTP_CHARS[randomValues[i] % OTP_CHARS.length]);
  }
  return chars.join('');
}

export function bcryptGenSalt() {
  return new Promise((resolve, reject) =>
    bcrypt.genSalt(10, function (error, salt) {
      if (error) reject(error);
      resolve(salt);
    })
  );
}

export function bcryptGenHash(text, salt) {
  return new Promise((resolve, reject) =>
    bcrypt.hash(text, salt, function (error, hash) {
      if (error) reject(error);
      resolve(hash);
    })
  );
}

export function bcryptCompare(text, hash) {
  return new Promise((resolve, reject) =>
    bcrypt.compare(text, hash, function (error, result) {
      if (error) reject(error);
      resolve(result);
    })
  );
}

export const IPV4_REGEX = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}$/;
export const IPV6_REGEX = /^(?:(?:[a-fA-F\d]{1,4}:){7}(?:[a-fA-F\d]{1,4}|:)|(?:[a-fA-F\d]{1,4}:){6}(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|:[a-fA-F\d]{1,4}|:)|(?:[a-fA-F\d]{1,4}:){5}(?::(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,2}|:)|(?:[a-fA-F\d]{1,4}:){4}(?:(?::[a-fA-F\d]{1,4}){0,1}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,3}|:)|(?:[a-fA-F\d]{1,4}:){3}(?:(?::[a-fA-F\d]{1,4}){0,2}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,4}|:)|(?:[a-fA-F\d]{1,4}:){2}(?:(?::[a-fA-F\d]{1,4}){0,3}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,5}|:)|(?:[a-fA-F\d]{1,4}:){1}(?:(?::[a-fA-F\d]{1,4}){0,4}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,6}|:)|(?::(?:(?::[a-fA-F\d]{1,4}){0,5}:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)){3}|(?::[a-fA-F\d]{1,4}){1,7}|:)))$/;

export const ASN_MIN = 0;
export const ASN_MAX = 4294967295;

export const MAIL_REGEX = /(?:[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*|"(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*")@(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-z0-9-]*[a-z0-9]:(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21-\x5a\x53-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])+)\])/;
