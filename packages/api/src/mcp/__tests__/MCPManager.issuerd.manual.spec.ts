import { Keyv } from 'keyv';
import mongoose from 'mongoose';
import { createCibaOperationStore as createStore } from '@librechat/data-schemas';
import type { TokenMethods, IUser } from '@librechat/data-schemas';
import type { MCPOAuthFlowMetadata, MCPOAuthTokens, OAuthClientInformation } from '~/mcp/oauth';
import type { OAuthStartOptions } from '~/mcp/types';
import type * as t from '~/mcp/types';
import { MockKeyv, InMemoryTokenStore } from './helpers/oauthTestServer';
import { MCPServersRegistry } from '~/mcp/registry/MCPServersRegistry';
import { CibaClient, CibaError, CibaService } from '~/mcp/oauth/ciba';
import { MCPTokenStorage, MCPOAuthHandler } from '~/mcp/oauth';
import { FlowStateManager } from '~/flow/manager';
import { MCPConnection } from '~/mcp/connection';
import { MCPManager } from '~/mcp/MCPManager';

jest.mock('@librechat/data-schemas', () => {
  process.env.CREDS_KEY = '0'.repeat(64);
  return {
    ...jest.requireActual('@librechat/data-schemas'),
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    getTenantId: jest.fn(),
    tenantStorage: {
      getStore: jest.fn(),
      run: jest.fn((_context, fn: () => Promise<unknown>) => fn()),
    },
  };
});

jest.mock('~/mcp/mcpConfig', () => ({
  mcpConfig: {
    CONNECTION_CHECK_TTL: 0,
    OAUTH_HANDLING_TIMEOUT: 120000,
    USER_CONNECTION_IDLE_TIMEOUT: 30 * 60 * 1000,
    TOOLS_LIST_MAX_PAGES: 50,
    TOOLS_LIST_MAX_TOOLS: 1000,
    TOOLS_LIST_MAX_BYTES: 5 * 1024 * 1024,
    TOOLS_LIST_TIMEOUT_MS: 30000,
  },
}));

const ENABLED = process.env.ISSUERD_E2E === '1';
const describeIssuerd = ENABLED ? describe : describe.skip;
const SERVER_NAME = 'issuerd';
const USER_ID = 'librechat-operator';
const REALM = process.env.REALM ?? 'mcp-demo';
const ISSUER = (process.env.ISSUERD_ISSUER ?? `http://127.0.0.1:8080/realms/${REALM}`).replace(
  /\/$/,
  '',
);
const RESOURCE = `${ISSUER}/mcp`;
const CLIENT_ID = process.env.MCP_CONFIDENTIAL_CLIENT_ID ?? 'mcp-admin-confidential';
const CLIENT_SECRET = process.env.MCP_CLIENT_SECRET ?? 'mcp-step-up-secret';
const USERNAME = process.env.MCP_USERNAME ?? 'mcp-admin';
const PASSWORD = process.env.MCP_PASSWORD ?? 'Password123!';
const TARGET = process.env.MCP_TARGET_USERNAME ?? 'mcp-step-up-target';
const OTHER_USERNAME = 'mcp-observer';
const CALLBACK = 'http://127.0.0.1:8080/api/mcp/issuerd/oauth/callback';
const RETURN_TO = 'http://127.0.0.1:8080/callback';
const BASE = ISSUER.slice(0, ISSUER.indexOf('/realms/'));
const TOKEN_ENDPOINT = `${ISSUER}/protocol/openid-connect/token`;

function flowManager(): FlowStateManager<MCPOAuthTokens> {
  return new FlowStateManager(new MockKeyv<MCPOAuthTokens>() as unknown as Keyv, {
    ttl: 30000,
    ci: true,
  });
}

function redirect(response: Response, base: URL): URL {
  const location = response.headers.get('location');
  if (response.status !== 303 || !location) {
    throw new Error(`Expected a 303 response, received HTTP ${response.status}`);
  }
  return new URL(location, base);
}

function cookies(response: Response): string[] {
  return response.headers
    .getSetCookie()
    .map((value) => value.split(';', 1)[0])
    .filter((value) => value.includes('='));
}

async function ensureCallback(): Promise<void> {
  const admin = await fetch(`${BASE}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: process.env.ADMIN_USERNAME ?? 'admin',
      password: process.env.ADMIN_PASSWORD ?? 'admin',
    }),
  });
  if (!admin.ok) throw new Error(`Setup admin token failed with HTTP ${admin.status}`);
  const adminBody = (await admin.json()) as { access_token: string };
  const headers = { Authorization: `Bearer ${adminBody.access_token}` };
  const response = await fetch(`${BASE}/admin/realms/${REALM}/clients?max=100`, { headers });
  if (!response.ok) throw new Error(`Setup clients list failed with HTTP ${response.status}`);
  const clients = (await response.json()) as Array<{
    id: string;
    client_id?: string;
    clientId?: string;
  }>;
  const existing = clients.find((client) => (client.client_id ?? client.clientId) === CLIENT_ID);
  if (!existing) throw new Error('MCP acceptance client was not provisioned');
  const detailResponse = await fetch(`${BASE}/admin/realms/${REALM}/clients/${existing.id}`, {
    headers,
  });
  if (!detailResponse.ok)
    throw new Error(`Setup client read failed with HTTP ${detailResponse.status}`);
  const detail = (await detailResponse.json()) as { redirect_uris?: string[] };
  const update = await fetch(`${BASE}/admin/realms/${REALM}/clients/${existing.id}`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...detail,
      secret: CLIENT_SECRET,
      redirect_uris: [...new Set([...(detail.redirect_uris ?? []), CALLBACK, RETURN_TO])],
    }),
  });
  if (!update.ok) throw new Error(`Setup callback update failed with HTTP ${update.status}`);
  const targetResponse = await fetch(
    `${BASE}/admin/realms/${REALM}/users?username=${encodeURIComponent(TARGET)}`,
    { headers },
  );
  if (!targetResponse.ok)
    throw new Error(`Setup target lookup failed with HTTP ${targetResponse.status}`);
  const targets = (await targetResponse.json()) as unknown[];
  if (targets.length === 0) {
    const created = await fetch(`${BASE}/admin/realms/${REALM}/users`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: TARGET,
        email: `${TARGET}@example.com`,
        email_verified: true,
        enabled: true,
        first_name: 'Step-up',
        last_name: 'Target',
        requiredActions: [],
        credentials: [{ type: 'password', value: PASSWORD, temporary: false }],
      }),
    });
    if (!created.ok) throw new Error(`Setup target creation failed with HTTP ${created.status}`);
  }
}

async function login(
  authorizationUrl: string,
  username: string,
  password: string,
): Promise<{
  continuation: URL;
  cookies: string[];
}> {
  const url = new URL(authorizationUrl);
  const initial = await fetch(url, { redirect: 'manual' });
  const loginUrl = redirect(initial, url);
  const execution = loginUrl.searchParams.get('execution_id');
  const flowCookies = cookies(initial);
  if (!execution || flowCookies.length === 0) {
    throw new Error('Issuerd did not create a correlated browser login flow');
  }
  const endpoint = new URL('/api/v1/auth/login', BASE);
  endpoint.searchParams.set('realm', REALM);
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: flowCookies.join('; '),
    },
    body: new URLSearchParams({ execution_id: execution, username, password }),
    redirect: 'manual',
  });
  return { continuation: redirect(response, endpoint), cookies: cookies(response) };
}

async function authorize(authorizationUrl: string): Promise<string> {
  const { continuation } = await login(authorizationUrl, USERNAME, PASSWORD);
  const code = continuation.searchParams.get('code');
  if (!code) throw new Error('Issuerd callback did not include an authorization code');
  return code;
}

async function approveFresh(
  approvalUrl: string,
  username = USERNAME,
  action: 'approve' | 'deny' = 'approve',
): Promise<void> {
  const initialUrl = new URL(approvalUrl);
  const { continuation, cookies: sessionCookies } = await login(approvalUrl, username, PASSWORD);
  if (continuation.origin !== initialUrl.origin || continuation.pathname !== initialUrl.pathname) {
    throw new Error('Fresh login did not return to the exact approval endpoint');
  }
  if (continuation.searchParams.get('approval_id') !== initialUrl.searchParams.get('approval_id')) {
    throw new Error('Fresh login changed the approval operation');
  }
  if (sessionCookies.length === 0) throw new Error('Fresh approval did not create an SSO session');
  const page = await fetch(continuation, {
    headers: { Cookie: sessionCookies.join('; ') },
    redirect: 'manual',
  });
  if (page.status !== 200) throw new Error(`Approval page returned HTTP ${page.status}`);
  const html = await page.text();
  for (const expected of ['users_delete', '&quot;confirmation&quot;: &quot;DELETE&quot;']) {
    if (!html.includes(expected)) throw new Error('Approval omitted the exact operation');
  }
  const proof = /name="csrf_proof" value="([^"]+)"/.exec(html)?.[1];
  if (!proof) throw new Error('Approval had no session-bound CSRF proof');
  const decisionUrl = new URL(initialUrl);
  decisionUrl.search = '';
  const decision = await fetch(decisionUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: sessionCookies.join('; '),
    },
    body: new URLSearchParams({
      approval_id: initialUrl.searchParams.get('approval_id')!,
      csrf_proof: proof,
      action,
    }),
    redirect: 'manual',
  });
  if (decision.status === 303) {
    if (decision.headers.get('location') !== RETURN_TO) {
      throw new Error('Approval returned a different redirect target');
    }
    return;
  }
  if (decision.status !== 200)
    throw new Error(`Approval decision returned HTTP ${decision.status}`);
  if (action === 'approve' && !(await decision.text()).includes(RETURN_TO)) {
    throw new Error('Approval did not offer the exact registered return target');
  }
}

async function safeDisconnect(connection: MCPConnection | undefined): Promise<void> {
  if (!connection) return;
  (connection as unknown as { shouldStopReconnecting: boolean }).shouldStopReconnecting = true;
  connection.removeAllListeners();
  await connection.disconnect().catch(() => undefined);
}

interface CapturedGrant {
  accessToken: string;
  tokenType: string;
  scope: string;
  expiresIn: number;
  refreshToken?: string;
  authReqId: string;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Expected a JSON object');
  }
  return value as Record<string, unknown>;
}

function text(result: t.FormattedToolResponse): Record<string, unknown> {
  return object(JSON.parse(result[0]));
}

describeIssuerd('MCPManager against real Issuerd exact-operation CIBA', () => {
  let config: t.MCPOptions;
  let flows: FlowStateManager<MCPOAuthTokens>;
  let manager: MCPManager;
  let connection: MCPConnection | undefined;
  let store: ReturnType<typeof createStore>;
  let tokens: MCPOAuthTokens;
  let captured: CapturedGrant | undefined;
  const user = { id: USER_ID, username: USERNAME } as IUser;

  beforeAll(async () => {
    process.env.DOMAIN_SERVER = BASE;
    await ensureCallback();
    await mongoose.connect(
      process.env.MONGO_URI ??
        'mongodb://127.0.0.1:27017/librechat-ciba-e2e?replicaSet=rs0&directConnection=true',
    );
    MCPServersRegistry.createInstance(mongoose, ['127.0.0.1:8080'], ['127.0.0.1:8080']);
  }, 60000);

  afterAll(async () => {
    await mongoose.disconnect();
    jest.restoreAllMocks();
  });

  beforeEach(async () => {
    await ensureCallback();
    await mongoose.connection.dropDatabase();
    store = createStore(mongoose);
    captured = undefined;
    const execute = CibaService.prototype.execute;
    jest.spyOn(CibaService.prototype, 'execute').mockImplementation(async function (
      this: CibaService,
      scope,
      grant,
      run,
    ) {
      captured = {
        accessToken: grant.accessToken,
        tokenType: grant.tokenType,
        scope: grant.scope,
        expiresIn: grant.expiresIn,
        refreshToken: grant.refreshToken,
        authReqId: String((await store.readPayload(scope))!.authReqId),
      };
      return execute.call(this, scope, grant, run);
    });
    manager = new MCPManager(undefined, undefined, undefined, store);
    config = {
      type: 'streamable-http',
      url: RESOURCE,
      requiresOAuth: true,
      oauth: {
        authorization_url: `${ISSUER}/protocol/openid-connect/auth`,
        token_url: TOKEN_ENDPOINT,
        redirect_uri: CALLBACK,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        scope: 'openid mcp:read mcp:write',
        dpop: { mode: 'required', alg: 'ES256' },
        ciba: { enabled: true, pollIntervalMs: 5000, return_to: RETURN_TO },
      },
    };
    const tokenStore = new InMemoryTokenStore();
    const tokenMethods: TokenMethods = {
      findToken: tokenStore.findToken,
      createToken: tokenStore.createToken,
      replaceTokenIfCurrent: jest.fn(),
      updateToken: tokenStore.updateToken,
      deleteTokens: tokenStore.deleteTokens,
    };
    flows = flowManager();
    const oauthStart = async (authorizationUrl: string) => {
      const code = await authorize(authorizationUrl);
      const flowId = MCPOAuthHandler.generateFlowId(USER_ID, SERVER_NAME);
      const state = await flows.getFlowState(flowId, 'mcp_oauth');
      const metadata = state!.metadata as MCPOAuthFlowMetadata;
      const clientInfo = metadata.clientInfo as OAuthClientInformation;
      const clientMetadata = MCPOAuthHandler.buildStoredClientMetadata(
        metadata.metadata,
        metadata.resourceMetadata,
        metadata.serverUrl,
        metadata.clientSource,
        metadata.dpop,
      )!;
      tokens = await MCPOAuthHandler.completeOAuthFlow(
        flowId,
        code,
        flows as FlowStateManager<MCPOAuthTokens>,
        {},
        async (exchanged, completePersistedFlow) => {
          const stored = await MCPTokenStorage.storeTokens({
            userId: USER_ID,
            serverName: SERVER_NAME,
            tokens: exchanged,
            ...tokenMethods,
            clientInfo,
            metadata: clientMetadata,
          });
          await completePersistedFlow(stored);
          return stored;
        },
        undefined,
        undefined,
        manager.dpopSessions,
      );
    };
    await manager.initialize({ [SERVER_NAME]: config });
    connection = await manager.getUserConnection({
      serverName: SERVER_NAME,
      serverConfig: config,
      user,
      flowManager: flows,
      tokenMethods,
      oauthStart,
    });
    const subject = object(
      JSON.parse(Buffer.from(tokens.access_token.split('.')[1], 'base64url').toString('utf8')),
    ).sub;
    if (typeof subject !== 'string') throw new Error('Issuerd subject is missing');
    user.openidId = subject as string;
  }, 120000);

  afterEach(async () => {
    await safeDisconnect(connection);
    await manager.disconnectUserConnections(USER_ID);
    connection = undefined;
  });

  function call(
    toolName: string,
    toolArguments: Record<string, unknown>,
    oauthStart: (url: string, options?: OAuthStartOptions) => Promise<void>,
  ) {
    return manager.callTool({
      serverName: SERVER_NAME,
      serverConfig: config,
      user,
      toolName,
      toolArguments,
      provider: 'openai',
      flowManager: flows,
      oauthStart,
    });
  }

  async function searchTarget(): Promise<number> {
    const result = await call('users_search', { username: TARGET, first: 0, max: 20 }, jest.fn());
    const users = text(result).users;
    return Array.isArray(users) ? users.length : -1;
  }

  async function grantRequest(tool: string, arguments_: Record<string, unknown>) {
    const session = connection!.getDpopSession()!;
    const headers: Record<string, string> = {
      Accept: 'application/json, text/event-stream',
      'Content-Type': 'application/json',
      'MCP-Protocol-Version': '2025-11-25',
      Authorization: `DPoP ${captured!.accessToken}`,
    };
    for (let attempt = 0; attempt < 2; attempt++) {
      headers.DPoP = await session.createProof({
        method: 'POST',
        url: RESOURCE,
        accessToken: captured!.accessToken,
        nonce: session.getNonce('resource', RESOURCE),
      });
      const response = await fetch(RESOURCE, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: tool, arguments: arguments_ },
        }),
      });
      const nonce = response.headers.get('dpop-nonce');
      if (nonce) session.setNonce('resource', RESOURCE, nonce);
      if (
        attempt === 0 &&
        response.status === 401 &&
        response.headers.get('www-authenticate')?.includes('use_dpop_nonce')
      ) {
        await response.body?.cancel();
        continue;
      }
      return { status: response.status, body: object(await response.json()) };
    }
    throw new Error('DPoP nonce retry did not terminate');
  }

  it('approves and executes exactly once, restores ordinary DPoP, and rejects replay or changed arguments', async () => {
    const before = await call('users_search', { search: 'mcp-', first: 0, max: 100 }, jest.fn());
    const users = text(before).users as Array<Record<string, unknown>>;
    const targetId = String(users.find((entry) => entry.username === TARGET)!.id);
    const otherId = String(users.find((entry) => entry.username === OTHER_USERNAME)!.id);
    expect((await connection!.fetchTools()).map((tool) => tool.name)).toEqual(
      expect.arrayContaining(['users_search', 'users_delete']),
    );
    const approval = jest.fn(async (url: string, options?: OAuthStartOptions) => {
      expect(options?.cibaOperation?.arguments).toEqual({ id: targetId, confirmation: 'DELETE' });
      expect(options?.cibaOperation?.subject).toBe(user.openidId);
      await approveFresh(url);
    });
    const ended = jest.fn(async () => undefined);
    const result = await manager.callTool({
      serverName: SERVER_NAME,
      serverConfig: config,
      user,
      toolName: 'users_delete',
      toolArguments: { id: targetId, confirmation: 'DELETE' },
      provider: 'openai',
      flowManager: flows,
      oauthStart: approval,
      oauthEnd: ended,
    });
    expect(approval).toHaveBeenCalledTimes(1);
    expect(ended).toHaveBeenCalledTimes(1);
    expect(text(result).status).toBe('completed');
    expect(connection!.getOAuthAccessToken() === tokens.access_token).toBe(true);
    expect(connection!.getConnectionState()).toBe('connected');
    expect(captured!.tokenType).toBe('DPoP');
    expect(captured!.scope).toBe('openid mcp:step_up');
    expect(captured!.expiresIn).toBeGreaterThan(0);
    expect(captured!.expiresIn).toBeLessThanOrEqual(120);
    expect(captured!.refreshToken).toBeUndefined();
    expect(await searchTarget()).toBe(0);

    const replay = await grantRequest('users_delete', { id: targetId, confirmation: 'DELETE' });
    expect(replay.status).toBe(200);
    expect(object(replay.body.result).isError).not.toBe(true);
    const changed = await grantRequest('users_delete', { id: otherId, confirmation: 'DELETE' });
    expect(changed.status).toBe(403);
    expect(object(changed.body).error).toBe('operation_binding_mismatch');
    const unrelated = await grantRequest('realm_get', {});
    expect(unrelated.status).toBe(403);
    const poll = await new CibaClient({
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      dpopSession: connection!.getDpopSession(),
    }).poll({
      tokenEndpoint: TOKEN_ENDPOINT,
      authReqId: captured!.authReqId,
      resource: RESOURCE,
      scope: 'openid mcp:step_up',
      intervalMs: 5000,
    });
    expect(poll.kind).toBe('invalid_grant');

    await expect(
      call('users_delete', { id: targetId, confirmation: 'DELETE' }, approval),
    ).rejects.toThrow(expect.objectContaining({ code: 'unknown' }));
    expect(approval).toHaveBeenCalledTimes(1);
    expect(await searchTarget()).toBe(0);
  }, 180000);

  it('does not execute after denial, a wrong-subject approval, or cancellation', async () => {
    const before = await call('users_search', { username: TARGET, first: 0, max: 20 }, jest.fn());
    const targetId = String((text(before).users as Array<Record<string, unknown>>)[0].id);
    const denied = jest.fn(async (url: string) => approveFresh(url, USERNAME, 'deny'));
    await expect(
      call('users_delete', { id: targetId, confirmation: 'DELETE' }, denied),
    ).rejects.toThrow(expect.objectContaining({ code: 'access_denied' }));
    expect(await searchTarget()).toBe(1);

    let wrongOperation = '';
    const wrong = jest.fn(async (_url: string, options?: OAuthStartOptions) => {
      wrongOperation = options!.cibaOperation!.id;
      throw new CibaError('access_denied');
    });
    await expect(
      call('users_delete', { id: targetId, confirmation: 'DELETE' }, wrong),
    ).rejects.toThrow(expect.objectContaining({ code: 'access_denied' }));
    expect(await searchTarget()).toBe(1);
    const cancelled = await manager.cancelCibaOperation({
      serverName: SERVER_NAME,
      user,
      operationId: wrongOperation,
    });
    expect(cancelled.status).toBe('cancelled');
    const other = await manager.cancelCibaOperation({
      serverName: SERVER_NAME,
      user: { ...user, id: 'other-user' } as IUser,
      operationId: wrongOperation,
    });
    expect(other.status).toBe('not_found');
    await expect(approveFresh(wrong.mock.calls[0][0], OTHER_USERNAME)).rejects.toThrow();
    expect(await searchTarget()).toBe(1);
  }, 180000);
});
