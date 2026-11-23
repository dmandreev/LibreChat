import { Keyv } from 'keyv';
import type { TokenMethods, IUser } from '@librechat/data-schemas';
import type {
  MCPOAuthFlowMetadata,
  MCPOAuthTokens,
  OAuthClientInformation,
  OAuthStoredClientMetadata,
} from '~/mcp/oauth';
import type * as t from '~/mcp/types';
import { MCPTokenStorage, MCPOAuthHandler, DpopSessionStore } from '~/mcp/oauth';
import { MockKeyv, InMemoryTokenStore } from './helpers/oauthTestServer';
import { MCPConnectionFactory } from '~/mcp/MCPConnectionFactory';
import { FlowStateManager } from '~/flow/manager';
import { MCPConnection } from '~/mcp/connection';

jest.mock('@librechat/data-schemas', () => ({
  logger: {
    info: jest.fn(),
    warn: jest.fn(),
    error: jest.fn(),
    debug: jest.fn(),
  },
  getTenantId: jest.fn(),
  tenantStorage: {
    getStore: jest.fn(),
    run: jest.fn((_context, fn: () => Promise<unknown>) => fn()),
  },
  encryptV2: jest.fn(async (val: string) => `enc:${val}`),
  decryptV2: jest.fn(async (val: string) => val.replace(/^enc:/, '')),
}));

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
const USER_ID = 'observer-user';
const REALM = process.env.REALM ?? 'mcp-demo';
const ISSUER = (process.env.ISSUERD_ISSUER ?? `http://127.0.0.1:8080/realms/${REALM}`).replace(
  /\/$/,
  '',
);
const RESOURCE = `${ISSUER}/mcp`;
const CLIENT_ID = process.env.MCP_CLIENT_ID ?? 'mcp-admin-native';
const USERNAME = process.env.MCP_USERNAME ?? 'mcp-observer';
const PASSWORD = process.env.MCP_PASSWORD ?? 'Password123!';
const CALLBACK = 'http://127.0.0.1:8080/api/mcp/issuerd/oauth/callback';

function flowManager(): FlowStateManager<MCPOAuthTokens> {
  return new FlowStateManager(new MockKeyv<MCPOAuthTokens>() as unknown as Keyv, {
    ttl: 30000,
    ci: true,
  });
}

async function ensureCallback(): Promise<void> {
  const base = ISSUER.slice(0, ISSUER.indexOf('/realms/'));
  const admin = await fetch(`${base}/realms/master/protocol/openid-connect/token`, {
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
  const clientsResponse = await fetch(`${base}/admin/realms/${REALM}/clients?max=100`, { headers });
  if (!clientsResponse.ok)
    throw new Error(`Setup clients list failed with HTTP ${clientsResponse.status}`);
  const clients = (await clientsResponse.json()) as Array<{
    id: string;
    client_id?: string;
    clientId?: string;
  }>;
  const existing = clients.find((client) => (client.client_id ?? client.clientId) === CLIENT_ID);
  if (!existing) throw new Error('MCP acceptance client was not provisioned');
  const detailResponse = await fetch(`${base}/admin/realms/${REALM}/clients/${existing.id}`, {
    headers,
  });
  if (!detailResponse.ok)
    throw new Error(`Setup client read failed with HTTP ${detailResponse.status}`);
  const detail = (await detailResponse.json()) as { redirect_uris?: string[] };
  const update = await fetch(`${base}/admin/realms/${REALM}/clients/${existing.id}`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...detail,
      redirect_uris: [...new Set([...(detail.redirect_uris ?? []), CALLBACK])],
    }),
  });
  if (!update.ok) throw new Error(`Setup callback update failed with HTTP ${update.status}`);
}

function cookies(response: Response): string[] {
  return response.headers
    .getSetCookie()
    .map((value) => value.split(';', 1)[0])
    .filter((value) => value.includes('='));
}

function redirect(response: Response, base: URL): URL {
  const location = response.headers.get('location');
  if (response.status !== 303 || !location) {
    throw new Error(`Expected a 303 authorization response, received HTTP ${response.status}`);
  }
  return new URL(location, base);
}

async function authorize(authorizationUrl: string): Promise<string> {
  const url = new URL(authorizationUrl);
  const initial = await fetch(url, { redirect: 'manual' });
  const loginUrl = redirect(initial, url);
  const execution = loginUrl.searchParams.get('execution_id');
  const flowCookies = cookies(initial);
  if (!execution || flowCookies.length === 0) {
    throw new Error('Issuerd did not create a correlated browser login flow');
  }
  const login = new URL('/api/v1/auth/login', ISSUER.slice(0, ISSUER.indexOf('/realms/')));
  login.searchParams.set('realm', REALM);
  const response = await fetch(login, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: flowCookies.join('; '),
    },
    body: new URLSearchParams({ execution_id: execution, username: USERNAME, password: PASSWORD }),
    redirect: 'manual',
  });
  const callback = redirect(response, login);
  const code = callback.searchParams.get('code');
  if (!code) throw new Error('Issuerd callback did not include an authorization code');
  return code;
}

async function safeDisconnect(connection: MCPConnection | null): Promise<void> {
  if (!connection) return;
  (connection as unknown as { shouldStopReconnecting: boolean }).shouldStopReconnecting = true;
  connection.removeAllListeners();
  await connection.disconnect().catch(() => undefined);
}

describeIssuerd('LibreChat against real Issuerd strict DPoP', () => {
  let connection: MCPConnection | null = null;
  let sessions: DpopSessionStore;
  let basic: t.BasicConnectionOptions;
  let options: t.OAuthConnectionOptions;
  let clientInfo: OAuthClientInformation;
  let clientMetadata: OAuthStoredClientMetadata;
  let tokens: MCPOAuthTokens;

  beforeAll(async () => {
    process.env.DOMAIN_SERVER = 'http://127.0.0.1:8080';
    await ensureCallback();
  }, 30000);

  beforeEach(() => {
    sessions = new DpopSessionStore();
    const tokenStore = new InMemoryTokenStore();
    const tokenMethods: TokenMethods = {
      findToken: tokenStore.findToken,
      createToken: tokenStore.createToken,
      replaceTokenIfCurrent: jest.fn(),
      updateToken: tokenStore.updateToken,
      deleteTokens: tokenStore.deleteTokens,
    };
    basic = {
      serverName: SERVER_NAME,
      serverConfig: {
        type: 'streamable-http',
        url: RESOURCE,
        requiresOAuth: true,
        oauth: {
          authorization_url: `${ISSUER}/protocol/openid-connect/auth`,
          token_url: `${ISSUER}/protocol/openid-connect/token`,
          client_id: CLIENT_ID,
          scope: 'openid mcp:read',
          dpop: { mode: 'required', alg: 'ES256' },
        },
      },
      allowedDomains: ['127.0.0.1:8080'],
      allowedAddresses: ['127.0.0.1:8080'],
    };
    options = {
      useOAuth: true,
      user: { id: USER_ID } as IUser,
      flowManager: flowManager(),
      tokenMethods,
      dpopSessions: sessions,
    };
  });

  afterEach(async () => {
    await safeDisconnect(connection);
    connection = null;
    sessions.clear();
    jest.clearAllMocks();
  });

  async function connect(): Promise<void> {
    const oauthStart = jest.fn(async (authorizationUrl: string) => {
      const code = await authorize(authorizationUrl);
      const flowId = MCPOAuthHandler.generateFlowId(USER_ID, SERVER_NAME);
      const state = await options.flowManager.getFlowState(flowId, 'mcp_oauth');
      const metadata = state!.metadata as MCPOAuthFlowMetadata;
      clientInfo = metadata.clientInfo!;
      clientMetadata = MCPOAuthHandler.buildStoredClientMetadata(
        metadata.metadata,
        metadata.resourceMetadata,
        metadata.serverUrl,
        metadata.clientSource,
        metadata.dpop,
      )!;
      tokens = await MCPOAuthHandler.completeOAuthFlow(
        flowId,
        code,
        options.flowManager as FlowStateManager<MCPOAuthTokens>,
        {},
        async (exchanged, completePersistedFlow) => {
          const stored = await MCPTokenStorage.storeTokens({
            userId: USER_ID,
            serverName: SERVER_NAME,
            tokens: exchanged,
            ...options.tokenMethods!,
            clientInfo,
            metadata: clientMetadata,
          });
          await completePersistedFlow(stored);
          return stored;
        },
        undefined,
        undefined,
        sessions,
      );
    });
    connection = await MCPConnectionFactory.create(basic, { ...options, oauthStart });
    expect(oauthStart).toHaveBeenCalledTimes(1);
  }

  it('lists and calls read-only tools with DPoP and rejects copied Bearer access', async () => {
    await connect();
    expect(tokens.token_type).toBe('DPoP');
    expect(tokens.dpop_jkt).toBe(clientMetadata.dpop_jkt);
    expect((await connection!.fetchTools()).some((tool) => tool.name === 'users_search')).toBe(
      true,
    );
    const result = await connection!.client.callTool({
      name: 'users_search',
      arguments: { search: 'mcp-', first: 0, max: 5 },
    });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toBeDefined();

    const stolen = await fetch(RESOURCE, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2025-11-25',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'bearer-replay-check', version: '1.0' },
        },
      }),
    });
    expect(stolen.status).toBe(401);
  }, 120000);

  it('requires a fresh interactive flow after ephemeral key loss', async () => {
    await connect();
    await safeDisconnect(connection);
    connection = null;
    sessions.clear();
    const oauthStart = jest.fn();
    const pending = flowManager();

    await expect(
      MCPConnectionFactory.create(basic, {
        ...options,
        flowManager: pending,
        oauthStart,
        returnOnOAuth: true,
      }),
    ).rejects.toThrow('OAuth flow initiated');
    await pending.deleteFlow(MCPOAuthHandler.generateFlowId(USER_ID, SERVER_NAME), 'mcp_oauth');
    expect(oauthStart).toHaveBeenCalledTimes(1);
  }, 120000);
});
