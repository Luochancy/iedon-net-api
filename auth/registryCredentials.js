import { MAIL_REGEX } from '../common/helper.js';

export const SupportedAuthType = {
  PASSWORD: 0,
  PGP_ASCII_ARMORED_CLEAR_SIGN: 1,
  EMAIL: 2,
  SSH: 3,
};

const SSH_TYPE = /^(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/;
const FINGERPRINT = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;
const OBJECT_FIELDS = new Set(['aut-num', 'mntner', 'person', 'role', 'organisation', 'key-cert', 'as-set',
  'as-block', 'domain', 'inetnum', 'inet6num', 'route', 'route6', 'route-set', 'rtr-set', 'registry', 'schema', 'telephony']);
const LOOKUP_OPTIONS = { punycode: false, follow: 0, verbose: false };
const NOT_FOUND = /^%\s*(?:ERROR:\s*101\s*:\s*)?(?:no (?:entries|objects|results)(?: found)?|not found)\b/im;
const HIDDEN_AUTH = /^(?:\[|\*)?\s*(?:redacted|filtered|hidden|not disclosed)\b/i;
const HANDLE = /^[A-Z0-9][A-Z0-9_.-]{0,127}$/i;

function readRegistryObject(text, kind, handle) {
  const records = [];
  let record = new Map();
  let lastField;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) {
      if (record.size) records.push(record);
      record = new Map();
      lastField = undefined;
      continue;
    }
    if (/^\s*[%#]/.test(line)) continue;
    if (lastField && /^[ \t+]/.test(line)) {
      lastField[lastField.length - 1] += ` ${line.replace(/^[ \t+]+/, '').trimEnd()}`;
      continue;
    }
    const match = /^([a-z][a-z0-9-]*)[ \t]*:[ \t]*(.*)$/i.exec(line);
    if (!match) continue;
    const field = match[1].toLowerCase();
    if (OBJECT_FIELDS.has(field) && record.size) {
      records.push(record);
      record = new Map();
    }
    lastField = record.get(field) ?? [];
    lastField.push(match[2].trim());
    record.set(field, lastField);
  }
  if (record.size) records.push(record);

  const exact = records.filter(fields => {
    const key = kind === 'contact' ? 'nic-hdl' : kind;
    return (kind !== 'contact' || fields.has('person') || fields.has('role')) &&
      fields.get(key)?.length === 1 && fields.get(key)[0].toUpperCase() === handle.toUpperCase();
  });
  return exact.length === 1 ? exact[0] : undefined;
}

function references(record, field) {
  return [...new Set((record.get(field) ?? []).flatMap(value =>
    value.split(/\s+#/)[0].split(',').map(handle => handle.trim().toUpperCase()).filter(Boolean),
  ))];
}

function hasVisibleAuth(fields) {
  let hasKey = false;
  collectMethods(fields, false, () => { hasKey = true; });
  if (hasKey) return true;
  if (fields.has('ssh-public-key') || fields.has('pgp-fingerprint')) return false;
  const auth = fields.get('auth') ?? [];
  return auth.length > 0 && auth.every(value => value && !HIDDEN_AUTH.test(value) &&
    !/^(?:pgp-fingerprint|ssh-|ecdsa-sha2-|sk-)/i.test(value));
}

async function lookupRegistryObject(app, kind, handle) {
  if (!HANDLE.test(handle)) return { status: 'incomplete' };
  let notFound = 0;
  for (let attempt = 0; attempt < 2; attempt++) {
    let raw;
    try {
      raw = await app.whois.lookup(handle, LOOKUP_OPTIONS);
    } catch {
      continue;
    }
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const fields = readRegistryObject(raw, kind, handle);
    if (fields && (kind !== 'mntner' || hasVisibleAuth(fields)) &&
        (kind !== 'aut-num' || references(fields, 'mnt-by').length)) return { status: 'ok', fields };
    if (!fields && NOT_FOUND.test(raw)) notFound++;
  }
  return { status: notFound === 2 ? 'missing' : 'incomplete' };
}

async function lookupReferences(app, kind, handles) {
  const results = [];
  for (const handle of handles) results.push({ handle, ...await lookupRegistryObject(app, kind, handle) });
  return results;
}

function collectMethods(fields, enableEmail, add) {
  const addPgp = value => {
    const fingerprint = value.split(/\s+#/)[0].replace(/^0x/i, '').replace(/\s+/g, '').toLowerCase();
    if (FINGERPRINT.test(fingerprint)) add(SupportedAuthType.PGP_ASCII_ARMORED_CLEAR_SIGN, fingerprint);
  };
  const addSsh = value => {
    const [type, key] = value.split(/\s+/);
    if (SSH_TYPE.test(type) && /^[A-Za-z0-9+/]+={0,2}$/.test(key ?? '')) add(SupportedAuthType.SSH, value);
  };

  if (enableEmail) {
    for (const field of ['contact', 'e-mail', 'email', 'mail']) {
      for (const value of fields.get(field) ?? []) {
        const address = value.toLowerCase().match(MAIL_REGEX)?.[0];
        if (address) add(SupportedAuthType.EMAIL, address);
      }
    }
  }
  for (const value of fields.get('pgp-fingerprint') ?? []) addPgp(value);
  for (const value of fields.get('ssh-public-key') ?? []) addSsh(value);
  for (const value of fields.get('auth') ?? []) {
    const pgp = /^pgp-fingerprint\s+([^#]+)/i.exec(value);
    if (pgp) addPgp(pgp[1]);
    else addSsh(value);
  }
}

export async function queryAuthMethods(app, asn) {
  const label = `AS${asn}`;
  const root = await lookupRegistryObject(app, 'aut-num', label);
  if (root.status !== 'ok') {
    if (root.status === 'incomplete') app.logger.getLogger('whois').warn(`Incomplete Registry lookup for ${label}.`);
    return { person: label, availableAuthMethods: [], unavailable: root.status === 'incomplete' };
  }

  const [maintainers, contacts, preference] = await Promise.all([
    lookupReferences(app, 'mntner', references(root.fields, 'mnt-by')),
    lookupReferences(app, 'contact', references(root.fields, 'admin-c')),
    app.models.peerPreferences.findOne({ attributes: ['password'], where: { asn: Number(asn) } }),
  ]);
  const incompleteMaintainers = maintainers.filter(result => result.status !== 'ok');
  const incompleteContacts = contacts.some(result => result.status === 'incomplete');
  const collected = new Map();
  const add = (type, data) => collected.set(`${type}:${data ?? ''}`, { type, data });
  if (preference?.dataValues?.password) add(SupportedAuthType.PASSWORD);

  let person = root.fields.get('person')?.[0] ?? '';
  for (const fields of [root.fields, ...contacts.map(result => result.fields), ...maintainers.map(result => result.fields)]) {
    if (!fields) continue;
    collectMethods(fields, app.settings.mailSettings.enableLoginByMail, add);
    person = fields.get('person')?.[0] || person;
  }

  let methods = [...collected.values()];
  if (incompleteMaintainers.length) {
    const handles = incompleteMaintainers.map(result => HANDLE.test(result.handle) ? result.handle : 'invalid handle');
    app.logger.getLogger('whois').warn(`Incomplete maintainer credentials for ${label} (${handles.join(', ')}).`);
    // A confirmed key is usable even when an independent maintainer lookup failed.
    methods = methods.filter(method => method.type === SupportedAuthType.SSH ||
      method.type === SupportedAuthType.PGP_ASCII_ARMORED_CLEAR_SIGN);
  }
  return {
    person: person || label,
    availableAuthMethods: methods.map((method, id) => ({ id, ...method })),
    unavailable: !methods.length && (incompleteMaintainers.length > 0 || incompleteContacts),
  };
}
