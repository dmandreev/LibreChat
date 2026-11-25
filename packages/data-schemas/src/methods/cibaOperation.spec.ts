import mongoose from 'mongoose';
import { MongoMemoryServer } from 'mongodb-memory-server';
import type { CibaOperationRecord } from '~/models/cibaOperation';
import { createCibaOperationStore } from './cibaOperation';

jest.mock('~/crypto', () => ({
  encryptV2: jest.fn(async (value: string) => `enc:${Buffer.from(value).toString('base64')}`),
  decryptV2: jest.fn(async (value: string) =>
    Buffer.from(value.replace(/^enc:/, ''), 'base64').toString('utf8'),
  ),
}));

jest.mock('~/config/winston', () => ({
  error: jest.fn(),
  warn: jest.fn(),
  info: jest.fn(),
  debug: jest.fn(),
}));

const NOW = new Date();

function input(operationId = 'operation-1') {
  return {
    tenantId: 'tenant',
    userId: 'user',
    serverName: 'issuerd',
    clientId: 'client',
    tool: 'users_delete',
    operationId,
    subject: 'subject',
    argumentsHash: 'hash',
    requiredScope: 'openid mcp:step_up',
    resource: 'https://mcp.example.test/realm/mcp',
    cibaEndpoint: 'https://idp.example.test/ciba',
    tokenEndpoint: 'https://idp.example.test/token',
    bindingMessage: 'Delete the synthetic user',
    expiresAt: new Date(NOW.getTime() + 300_000),
    nextPollAt: NOW,
    pollIntervalMs: 5000,
    payload: {
      authReqId: 'request-id',
      approvalUrl: 'https://idp.example.test/approve',
      arguments: { id: 'target' },
    },
  };
}

function scope(record: CibaOperationRecord) {
  return {
    id: record.id,
    tenantId: record.tenantId,
    userId: record.userId,
    serverName: record.serverName,
  };
}

describe('CIBA operation store', () => {
  let mongo: MongoMemoryServer;
  let store: ReturnType<typeof createCibaOperationStore>;
  let replica: ReturnType<typeof createCibaOperationStore>;

  beforeAll(async () => {
    mongo = await MongoMemoryServer.create();
    await mongoose.connect(mongo.getUri());
    store = createCibaOperationStore(mongoose);
    replica = createCibaOperationStore(mongoose);
  });

  afterAll(async () => {
    await mongoose.disconnect();
    await mongo.stop();
  });

  beforeEach(async () => {
    await mongoose.connection.dropDatabase();
  });

  it('encrypts provider state, scopes reads and rejects duplicate/secret payloads', async () => {
    const created = await store.create(input());
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const record = created.value;
    expect(record.id).toEqual(expect.any(String));
    expect(record.payload).toMatch(/^enc:/);
    expect(record.payload).not.toContain('request-id');
    await expect(store.readPayload(scope(record))).resolves.toMatchObject({
      authReqId: 'request-id',
    });
    await expect(store.get(scope(record))).resolves.toMatchObject({ state: 'requires_approval' });
    await expect(store.get({ ...scope(record), userId: 'other-user' })).resolves.toBeNull();
    await expect(store.getByOperation(input())).resolves.toMatchObject({ id: record.id });
    await expect(store.create(input())).resolves.toEqual({
      ok: false,
      error: { code: 'duplicate' },
    });
    for (const payload of [
      { access_token: 'must-not-persist' },
      { password: 'must-not-persist' },
      { clientSecret: 'must-not-persist' },
      { nested: { privateKey: 'must-not-persist' } },
    ]) {
      await expect(store.create({ ...input(), payload })).resolves.toEqual({
        ok: false,
        error: { code: 'secret_payload' },
      });
    }
  });

  it('allows one polling claimant and one exact execution across replicas', async () => {
    const created = await store.create(input());
    if (!created.ok) throw new Error('create failed');
    const record = created.value;
    const firstPoll = await store.claimPoll(scope(record), NOW, 5000);
    expect(firstPoll).toMatchObject({ state: 'pending', attempts: 1, version: 1 });
    expect(await replica.claimPoll(scope(record), NOW, 5000)).toBeNull();

    const approved = await store.setPollResult(scope(record), 1, 'approved', NOW, {
      grantExpiresAt: new Date(NOW.getTime() + 120_000),
    });
    expect(approved).toMatchObject({ state: 'approved', version: 2 });
    const execution = {
      operationId: record.operationId,
      subject: record.subject,
      argumentsHash: record.argumentsHash,
      resource: record.resource,
      cibaEndpoint: record.cibaEndpoint,
      now: NOW,
    };
    expect(
      await store.claimExecution(scope(record), { ...execution, argumentsHash: 'changed' }),
    ).toBeNull();
    expect(
      await replica.claimExecution({ ...scope(record), userId: 'other' }, execution),
    ).toBeNull();
    expect(await store.claimExecution(scope(record), execution)).toMatchObject({
      state: 'executing',
      version: 3,
    });
    expect(await replica.claimExecution(scope(record), execution)).toBeNull();
    await expect(store.finishExecution(scope(record), 3, 'completed', NOW)).resolves.toMatchObject({
      state: 'completed',
      version: 4,
    });
    expect(await store.claimExecution(scope(record), execution)).toBeNull();
  });

  it('supports polling backoff, denial, cancellation, expiry and restart recovery', async () => {
    const created = await store.create(input());
    if (!created.ok) throw new Error('create failed');
    const record = created.value;
    await store.claimPoll(scope(record), NOW, 5000);
    const slowed = await store.setPollResult(scope(record), 1, 'pending', NOW, {
      intervalMs: 10000,
    });
    expect(slowed).toMatchObject({ state: 'pending', pollIntervalMs: 10000 });
    await store.claimPoll(scope(record), new Date(NOW.getTime() + 10000), 10000);
    const denied = await replica.setPollResult(scope(record), 3, 'denied', NOW);
    expect(denied).toMatchObject({ state: 'denied' });

    const cancelling = await store.create(input('operation-cancel'));
    if (!cancelling.ok) throw new Error('create failed');
    await expect(store.cancel(scope(cancelling.value), NOW)).resolves.toMatchObject({
      state: 'cancelled',
    });
    await expect(store.cancel(scope(cancelling.value), NOW)).resolves.toBeNull();

    const expiring = await store.create({ ...input('operation-expired'), expiresAt: NOW });
    if (!expiring.ok) throw new Error('create failed');
    await expect(store.get(scope(expiring.value))).resolves.toMatchObject({ state: 'expired' });

    const recovering = await store.create(input('operation-recover'));
    if (!recovering.ok) throw new Error('create failed');
    await store.claimPoll(scope(recovering.value), NOW, 5000);
    await store.setPollResult(scope(recovering.value), 1, 'approved', NOW, {
      grantExpiresAt: new Date(NOW.getTime() + 120000),
    });
    await expect(replica.recover(scope(recovering.value), NOW)).resolves.toMatchObject({
      state: 'unknown',
    });
  });
});
