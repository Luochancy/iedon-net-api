import { afterAll, beforeAll, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Hono } from 'hono';
import { bcryptGenHash, bcryptGenSalt } from '../common/helper.js';
import { useDbContext } from '../db/dbContext.js';
import { PEERING_STATUS as status } from '../handlers/services/peeringService.js';
import { registerRoutes } from '../routes.js';

const logger = { getLogger: () => ({ error() {}, warn() {} }) };
const operator = 4242422189;
const router = randomUUID();
const app = {
  logger,
  server: new Hono(),
  settings: { authHandler: { agentApiKey: 'test-only agent key' } },
  redis: { getData: async () => null, deleteData: async () => true, removeEnumSession: async () => true },
  fetch: { get: async () => ({ status: 200, data: { code: 0 } }) },
};
let authorization;

beforeAll(async () => {
  await useDbContext(app, { dialect: 'sqlite', storage: ':memory:' });
  await app.models.routers.create({ uuid: router, name: 'Test router', callbackUrl: 'http://agent.test', agentSecret: 'test-only callback key', linkTypes: '["wireguard"]' });
  authorization = `Bearer ${await bcryptGenHash(`${app.settings.authHandler.agentApiKey}${router}`, await bcryptGenSalt())}`;
  app.server.use(async (c, next) => {
    c.set('app', app);
    c.set('authSession', { activeAsn: operator, asns: [operator] });
    c.set('state', { asn: String(operator) });
    if (c.req.method === 'POST') c.set('body', await c.req.json());
    await next();
  });
  registerRoutes(app);
});

afterAll(async () => { await app.sequelize?.close(); });

const agent = (action, body) => app.server.request(`/agent/${router}/${action}`, {
  method: body ? 'POST' : 'GET',
  headers: { Authorization: authorization, 'Content-Type': 'application/json' },
  body: body && JSON.stringify(body),
});
const post = (path, action, values) => app.server.request(path, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ action, router, ...values }),
});
const admin = (action, values) => post('/admin', action, values);
const snapshot = async () => (await (await agent('sessions')).json()).data.bgpSessions;

test('rejects stale session results and retains the router until cleanup is acknowledged', async () => {
  const settings = {
    asn: operator, type: 'wireguard', ipv6: 'fd00::1', mtu: 1420, policy: 1,
    extensions: [], credential: Buffer.alloc(32, 1).toString('base64'), data: { info: 'test' },
  };
  expect((await (await post('/session', 'add', settings)).json()).code).toBe(0);
  const [setup] = await snapshot();
  const { uuid } = setup;
  expect(setup.revision).toBeTruthy();

  expect((await (await post('/session', 'modify', { ...settings, ipv6: 'fd00::2', session: uuid })).json()).code).toBe(0);
  const [updated] = await snapshot();
  expect(updated.status).toBe(setup.status);
  expect(updated.revision).not.toBe(setup.revision);
  const confirmSetup = view => agent('modify', {
    session: uuid, expectedStatus: view.status, revision: view.revision, status: status.ENABLED,
  });
  expect((await confirmSetup(setup)).status).toBe(409);

  expect((await admin('disableSession', { session: uuid })).status).toBe(200);
  expect((await confirmSetup(updated)).status).toBe(409);
  const [disabled] = await snapshot();
  expect(disabled.status).toBe(status.DISABLED);
  expect(disabled.revision).not.toBe(setup.revision);

  expect((await admin('deleteSession', { session: uuid })).status).toBe(200);
  const [firstDelete] = await snapshot();
  expect(firstDelete.status).toBe(status.QUEUED_FOR_DELETE);
  const blocked = await admin('deleteRouter');
  expect(blocked.status).toBe(409);
  expect((await blocked.json()).data).toEqual({ sessionCount: 1 });

  // Even a repeated delete request changes the intent, so an old acknowledgement is stale.
  expect((await admin('deleteSession', { session: uuid })).status).toBe(200);
  const [latestDelete] = await snapshot();
  const confirm = revision => agent('modify', {
    session: uuid, expectedStatus: status.QUEUED_FOR_DELETE, revision, status: status.DELETED,
  });
  expect((await confirm(firstDelete.revision)).status).toBe(409);
  expect((await confirm(latestDelete.revision)).status).toBe(200);
  expect(await snapshot()).toEqual([]);
  expect((await admin('deleteRouter')).status).toBe(200);
  expect(await app.models.routers.findByPk(router)).toBeNull();
});

test('adds intent revisions to existing SQLite sessions with automatic alteration disabled', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'peerhub-session-test-'));
  const storage = join(directory, 'db.sqlite');
  const existing = { logger };
  const reopened = { logger };
  try {
    await useDbContext(existing, { dialect: 'sqlite', storage });
    const { uuid } = await existing.models.bgpSessions.create({ router, asn: operator, interface: 'wg-legacy', status: status.ENABLED });
    await existing.sequelize.query('ALTER TABLE bgp_sessions DROP COLUMN intent_revision');
    await existing.sequelize.close();
    delete existing.sequelize;
    await useDbContext(reopened, { dialect: 'sqlite', storage, alter: false });
    const session = await reopened.models.bgpSessions.findByPk(uuid);
    expect(session.status).toBe(status.ENABLED);
    expect(session.intentRevision).toBe('00000000-0000-0000-0000-000000000000');
  } finally {
    await reopened.sequelize?.close();
    await existing.sequelize?.close();
    await unlink(storage);
    await rmdir(directory);
  }
});
