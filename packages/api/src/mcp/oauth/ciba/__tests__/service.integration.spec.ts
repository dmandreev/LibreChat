import mongoose from 'mongoose';
import { createServer } from 'http';
import { MongoMemoryServer } from 'mongodb-memory-server';
import { createCibaOperationStore } from '@librechat/data-schemas';
import type { CibaStartOperation } from '../types';
import { getFreePort, trackSockets } from '../../../__tests__/helpers/oauthTestServer';
import { CibaService } from '../service';
import { DpopSession } from '../../dpop';
import { CibaClient } from '../client';
import { CibaError } from '../errors';

jest.mock('@librechat/data-schemas', () => {
  process.env.CREDS_KEY = '0'.repeat(64);
  return jest.requireActual('@librechat/data-schemas');
});

type AsState =
  | 'pending'
  | 'slow_down'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'invalid_grant'
  | 'unavailable'
  | 'unknown';

describe('CIBA service against a mock authorization server', () => {
  let mongo: MongoMemoryServer;
  let server: ReturnType<typeof createServer>;
  let store: ReturnType<typeof createCibaOperationStore>;
  let base: string;
  let now: number;
  let state: AsState;
  let tokenRequests: number;
  let cibaRequests: number;
  let effects: number;
  let service: CibaService;
  let client: CibaClient;
  let destroySockets: () => Promise<void>;

  beforeAll(async () => {
    mongo = await MongoMemoryServer.create();
    await mongoose.connect(mongo.getUri());
    const port = await getFreePort();
    base = `http://127.0.0.1:${port}`;
    server = createServer((req, res) => {
      void (async () => {
        const chunks: Uint8Array[] = [];
        for await (const chunk of req) chunks.push(chunk as Uint8Array);
        const params = new URLSearchParams(Buffer.concat(chunks).toString());
        const json = (status: number, body: object) => {
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(body));
        };
        if (req.url === '/ciba' && req.method === 'POST') {
          cibaRequests++;
          if (
            params.get('scope') !== 'openid mcp:step_up' ||
            params.get('login_hint') !== 'subject'
          ) {
            json(400, { error: 'invalid_request' });
            return;
          }
          json(200, {
            auth_req_id: `request-${cibaRequests}`,
            approval_url: `${base}/approve/${cibaRequests}`,
            interval: 5,
            expires_in: 300,
          });
          return;
        }
        if (req.url === '/token' && req.method === 'POST') {
          tokenRequests++;
          if (!req.headers.dpop || !req.headers.authorization?.startsWith('Basic ')) {
            json(400, { error: 'invalid_dpop_proof' });
            return;
          }
          if (state === 'pending') {
            json(400, { error: 'authorization_pending' });
            return;
          }
          if (state === 'slow_down') {
            state = 'approved';
            json(400, { error: 'slow_down' });
            return;
          }
          if (state === 'approved') {
            json(200, {
              access_token: `grant-${tokenRequests}`,
              token_type: 'DPoP',
              expires_in: 120,
              scope: 'openid mcp:step_up',
            });
            return;
          }
          if (state === 'denied') {
            json(400, { error: 'access_denied' });
            return;
          }
          if (state === 'expired') {
            json(400, { error: 'expired_token' });
            return;
          }
          if (state === 'invalid_grant') {
            json(400, { error: 'invalid_grant' });
            return;
          }
          if (state === 'unavailable') {
            json(503, { error: 'temporarily_unavailable' });
            return;
          }
          json(400, { error: 'invalid_request' });
          return;
        }
        json(404, { error: 'not_found' });
      })().catch(() => {
        res.writeHead(500);
        res.end();
      });
    });
    destroySockets = trackSockets(server);
    await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
  });

  afterAll(async () => {
    await destroySockets();
    await mongoose.disconnect();
    await mongo.stop();
  });

  beforeEach(async () => {
    await mongoose.connection.dropDatabase();
    store = createCibaOperationStore(mongoose);
    now = Date.now();
    state = 'pending';
    tokenRequests = 0;
    cibaRequests = 0;
    effects = 0;
    const dpop = await DpopSession.create();
    client = new CibaClient({
      clientId: 'client',
      clientSecret: 'secret',
      dpopSession: dpop,
      requestTimeoutMs: 1000,
    });
    service = new CibaService({
      store,
      client,
      now: () => now,
    });
  });

  function operation(id = 'operation-1'): CibaStartOperation {
    return {
      tenantId: 'tenant',
      userId: 'user',
      serverName: 'issuerd',
      tool: 'users_delete',
      operationId: id,
      subject: 'subject',
      arguments: { id: 'target', confirmation: 'DELETE' },
      approvalTimeoutMs: 300000,
      maxGrantSeconds: 120,
      cibaEndpoint: `${base}/ciba`,
      tokenEndpoint: `${base}/token`,
      scope: 'openid mcp:step_up',
      loginHint: 'subject',
      bindingMessage: 'Delete the synthetic user',
      resource: 'https://mcp.example.test/mcp',
      parameters: { operation_id: id, return_to: 'https://app.example.test/' },
    };
  }

  function scope(id: string) {
    return { id, tenantId: 'tenant', userId: 'user', serverName: 'issuerd' };
  }

  async function approved(id: string) {
    const started = await service.start(operation(id));
    expect(started.status).toBe('requires_approval');
    state = 'approved';
    const result = await service.poll(scope(started.operation!.id));
    if (result.status !== 'approved')
      throw new Error(`Expected approval, received ${result.status}`);
    return result.grant;
  }

  it('completes exactly once, backs off and never replays a consumed operation', async () => {
    const started = await service.start(operation());
    expect(started.status).toBe('requires_approval');
    expect(await service.poll(scope(started.operation!.id))).toMatchObject({ status: 'pending' });
    now += 5000;
    state = 'slow_down';
    expect(await service.poll(scope(started.operation!.id))).toMatchObject({ status: 'pending' });
    expect(tokenRequests).toBe(2);
    expect(await service.poll(scope(started.operation!.id))).toMatchObject({ status: 'pending' });
    expect(tokenRequests).toBe(2);

    now += 10000;
    const approvedResult = await service.poll(scope(started.operation!.id));
    if (approvedResult.status !== 'approved') throw new Error('Expected approved grant');
    const grant = approvedResult.grant;
    const id = grant.id;
    expect(await service.poll(scope(id))).toMatchObject({ status: 'approved' });
    expect(tokenRequests).toBe(3);
    await expect(
      service.execute(scope(id), grant, async () => {
        effects++;
        return { deleted: true };
      }),
    ).resolves.toMatchObject({ status: 'completed', result: { deleted: true } });
    expect(effects).toBe(1);
    expect(await service.execute(scope(id), grant, async () => effects++)).toMatchObject({
      status: 'replay',
    });
    expect(effects).toBe(1);
    expect(await service.poll(scope(id))).toMatchObject({ status: 'completed' });
    expect(tokenRequests).toBe(3);
    expect(await service.start(operation())).toMatchObject({ status: 'completed' });
    expect(cibaRequests).toBe(1);
    expect(
      await service.start({ ...operation(), arguments: { id: 'changed', confirmation: 'DELETE' } }),
    ).toMatchObject({ status: 'conflict' });
    expect(cibaRequests).toBe(1);
  });

  it('stops on denial, expiry, invalid grant and execution failure', async () => {
    const denied = await service.start(operation('denied'));
    state = 'denied';
    expect(await service.poll(scope(denied.operation!.id))).toMatchObject({ status: 'denied' });
    expect(effects).toBe(0);

    const expired = await service.start(operation('expired'));
    state = 'expired';
    expect(await service.poll(scope(expired.operation!.id))).toMatchObject({ status: 'expired' });

    const invalid = await service.start(operation('invalid'));
    state = 'invalid_grant';
    expect(await service.poll(scope(invalid.operation!.id))).toMatchObject({ status: 'unknown' });

    const grant = await approved('failed-execution');
    await expect(
      service.execute(scope(grant.id), grant, async () => {
        effects++;
        throw new Error('unknown execution outcome');
      }),
    ).resolves.toMatchObject({ status: 'unknown' });
    expect(effects).toBe(1);
    expect(await service.execute(scope(grant.id), grant, async () => effects++)).toMatchObject({
      status: 'replay',
    });
    expect(effects).toBe(1);
  });

  it('requires same user, exact arguments and the original in-memory grant', async () => {
    const grant = await approved('binding');
    expect(await service.poll({ ...scope(grant.id), userId: 'other' })).toMatchObject({
      status: 'not_found',
    });
    expect(
      await service.execute(
        scope(grant.id),
        { ...grant, arguments: { id: 'changed', confirmation: 'DELETE' } },
        async () => effects++,
      ),
    ).toMatchObject({ status: 'replay' });
    expect(
      await service.execute(
        scope(grant.id),
        { ...grant, accessToken: 'forged' },
        async () => effects++,
      ),
    ).toMatchObject({ status: 'replay' });
    expect(effects).toBe(0);
  });

  it('recovers approved state as unknown after restart and never executes it', async () => {
    const grant = await approved('restart');
    const replica = new CibaService({ store, client: client, now: () => now });
    expect(await replica.recover(scope(grant.id))).toMatchObject({ status: 'unknown' });
    expect(await replica.execute(scope(grant.id), grant, async () => effects++)).toMatchObject({
      status: 'replay',
    });
    expect(await service.execute(scope(grant.id), grant, async () => effects++)).toMatchObject({
      status: 'replay',
    });
    expect(effects).toBe(0);
  });

  it('allows one polling claimant across replicas', async () => {
    const started = await service.start(operation('replica'));
    const replica = new CibaService({ store, client: client, now: () => now });
    const [left, right] = await Promise.all([
      service.poll(scope(started.operation!.id)),
      replica.poll(scope(started.operation!.id)),
    ]);
    expect([left.status, right.status].sort()).toEqual(['pending', 'pending']);
    expect(tokenRequests).toBe(1);
  });

  it('expires pending approval without another provider request and supports cancellation', async () => {
    const expiring = await service.start({ ...operation('timeout'), approvalTimeoutMs: 1000 });
    now += 1001;
    expect(await service.poll(scope(expiring.operation!.id))).toMatchObject({ status: 'expired' });
    expect(tokenRequests).toBe(0);

    const cancelling = await service.start(operation('cancel'));
    expect(await service.cancel(scope(cancelling.operation!.id))).toMatchObject({
      status: 'cancelled',
    });
    expect(await service.poll(scope(cancelling.operation!.id))).toMatchObject({
      status: 'cancelled',
    });
    expect(tokenRequests).toBe(0);
  });

  it('cancels start, polling and execution with the caller signal', async () => {
    const controller = new AbortController();
    const scoped = new CibaService({
      store,
      client: new CibaClient({
        clientId: 'client',
        clientSecret: 'secret',
        dpopSession: await DpopSession.create(),
        requestTimeoutMs: 1000,
        signal: controller.signal,
      }),
      now: () => now,
    });
    controller.abort();
    await expect(scoped.start(operation('cancel-start'))).rejects.toMatchObject({
      code: 'cancelled',
    });
    expect(cibaRequests).toBe(0);

    const started = await service.start(operation('cancel-poll'));
    controller.abort();
    await expect(scoped.poll(scope(started.operation!.id))).rejects.toMatchObject({
      code: 'cancelled',
    });
    expect(tokenRequests).toBe(0);

    const grant = await approved('cancel-execute');
    const executing = new AbortController();
    await expect(
      service.execute(
        scope(grant.id),
        grant,
        async () => {
          executing.abort();
          throw new CibaError('cancelled');
        },
        executing.signal,
      ),
    ).resolves.toMatchObject({ status: 'cancelled' });
    expect(effects).toBe(0);
    expect(await store.get(scope(grant.id))).toMatchObject({ state: 'cancelled' });
  });

  it('does not report completion when cancellation wins the execution race', async () => {
    const grant = await approved('cancel-during-execution');
    await expect(
      service.execute(scope(grant.id), grant, async () => {
        await service.cancel(scope(grant.id));
        return { deleted: true };
      }),
    ).resolves.toMatchObject({ status: 'cancelled' });
    expect(await store.get(scope(grant.id))).toMatchObject({ state: 'cancelled' });
  });

  it('keeps transport unavailability separate from an unknown execution result', async () => {
    const started = await service.start(operation('unavailable'));
    state = 'unavailable';
    expect(await service.poll(scope(started.operation!.id))).toMatchObject({
      status: 'unavailable',
    });
    now += 5000;
    state = 'approved';
    const approvedResult = await service.poll(scope(started.operation!.id));
    expect(approvedResult.status).toBe('approved');
  });
});
