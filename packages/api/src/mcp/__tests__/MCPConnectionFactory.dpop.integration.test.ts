import { Keyv } from 'keyv';
import type { TokenMethods, IUser } from '@librechat/data-schemas';
import type {
  MCPOAuthFlowMetadata,
  MCPOAuthTokens,
  OAuthClientInformation,
  OAuthStoredClientMetadata,
} from '~/mcp/oauth';
import type * as t from '~/mcp/types';
import { createDpopTestServer, type DpopTestServer } from './helpers/dpopTestServer';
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
  encryptV2: jest.fn(async (val: string) => `enc:${Buffer.from(val).toString('base64')}`),
  decryptV2: jest.fn(async (val: string) =>
    Buffer.from(val.replace(/^enc:/, ''), 'base64').toString('utf8'),
  ),
}));

jest.mock('~/auth', () => ({
  createSSRFSafeUndiciConnect: jest.fn(() => undefined),
  isOAuthUrlAllowed: jest.fn(() => false),
  isSSRFTarget: jest.fn(() => false),
  resolveHostnameSSRF: jest.fn(async () => false),
}));

jest.mock('~/mcp/mcpConfig', () => ({
  mcpConfig: {
    CONNECTION_CHECK_TTL: 0,
    OAUTH_HANDLING_TIMEOUT: 10 * 60 * 1000,
    USER_CONNECTION_IDLE_TIMEOUT: 30 * 60 * 1000,
    TOOLS_LIST_MAX_PAGES: 50,
    TOOLS_LIST_MAX_TOOLS: 1000,
    TOOLS_LIST_MAX_BYTES: 5 * 1024 * 1024,
    TOOLS_LIST_TIMEOUT_MS: 30000,
  },
}));

const SERVER_NAME = 'strict-dpop';
const USER_ID = 'user';
const CLIENT_ID = 'client';

function createFlowManager(): FlowStateManager<MCPOAuthTokens> {
  return new FlowStateManager(new MockKeyv<MCPOAuthTokens>() as unknown as Keyv, {
    ttl: 30000,
    ci: true,
  });
}

async function safeDisconnect(connection: MCPConnection | null): Promise<void> {
  if (!connection) return;
  (connection as unknown as { shouldStopReconnecting: boolean }).shouldStopReconnecting = true;
  connection.removeAllListeners();
  await connection.disconnect().catch(() => undefined);
}

interface InteractiveResult {
  connection: MCPConnection;
  tokens: MCPOAuthTokens;
  clientInfo: OAuthClientInformation;
  clientMetadata: OAuthStoredClientMetadata;
  basic: t.BasicConnectionOptions;
  options: t.OAuthConnectionOptions;
  dpopSessions: DpopSessionStore;
}

async function interactive(
  server: DpopTestServer,
  useDpop = true,
  callbackSessions?: DpopSessionStore,
  serverName = SERVER_NAME,
): Promise<InteractiveResult> {
  const dpopSessions = new DpopSessionStore();
  const tokenStore = new InMemoryTokenStore();
  const tokenMethods: TokenMethods = {
    findToken: tokenStore.findToken,
    createToken: tokenStore.createToken,
    replaceTokenIfCurrent: jest.fn(),
    updateToken: tokenStore.updateToken,
    deleteTokens: tokenStore.deleteTokens,
  };
  const flowManager = createFlowManager();
  const basic: t.BasicConnectionOptions = {
    serverName,
    serverConfig: {
      type: 'streamable-http',
      url: server.url,
      requiresOAuth: true,
      oauth: {
        authorization_url: new URL('authorize', server.url).href,
        token_url: new URL('token', server.url).href,
        client_id: CLIENT_ID,
        scope: 'read',
        ...(useDpop && { dpop: { mode: 'required' as const, alg: 'ES256' as const } }),
      },
    },
  };
  const options: t.OAuthConnectionOptions = {
    useOAuth: true,
    user: { id: USER_ID } as IUser,
    flowManager,
    tokenMethods,
    dpopSessions,
  };
  let tokens!: MCPOAuthTokens;
  let clientInfo!: OAuthClientInformation;
  let clientMetadata!: OAuthStoredClientMetadata;
  const oauthStart = jest.fn(async (authorizationUrl: string) => {
    const response = await fetch(authorizationUrl, { redirect: 'manual' });
    const code = new URL(response.headers.get('location')!).searchParams.get('code')!;
    const flowId = MCPOAuthHandler.generateFlowId(USER_ID, serverName);
    const state = await flowManager.getFlowState(flowId, 'mcp_oauth');
    const metadata = state!.metadata as MCPOAuthFlowMetadata;
    if (useDpop) {
      expect(metadata.dpopKey).toEqual(expect.any(String));
      expect(metadata.dpopKey).not.toContain('P-256');
    }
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
      flowManager,
      {},
      async (exchanged, completePersistedFlow) => {
        const stored = await MCPTokenStorage.storeTokens({
          userId: USER_ID,
          serverName,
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
      callbackSessions ?? dpopSessions,
    );
  });
  const connection = await MCPConnectionFactory.create(basic, {
    ...options,
    dpopSessions: callbackSessions ?? dpopSessions,
    oauthStart,
  });
  expect(oauthStart).toHaveBeenCalledTimes(1);
  return { connection, tokens, clientInfo, clientMetadata, basic, options, dpopSessions };
}

describe('MCPConnectionFactory with strict DPoP', () => {
  let server: DpopTestServer;
  const connections: MCPConnection[] = [];

  afterEach(async () => {
    await Promise.all(connections.splice(0).map(safeDisconnect));
    await server?.close();
    jest.clearAllMocks();
  });

  it('uses independent token/resource nonces and rejects a copied Bearer token', async () => {
    server = await createDpopTestServer();
    const result = await interactive(server);
    connections.push(result.connection);

    expect(await result.connection.isConnected()).toBe(true);
    expect((await result.connection.fetchTools()).some((tool) => tool.name === 'echo')).toBe(true);
    expect(result.tokens.token_type).toBe('DPoP');
    expect(result.tokens.dpop_jkt).toBe(result.clientMetadata.dpop_jkt);
    expect(server.tokenProofs.length).toBeGreaterThanOrEqual(2);
    expect(server.resourceProofs.length).toBeGreaterThanOrEqual(2);
    expect(server.tokenProofs[0].payload.nonce).toBeUndefined();
    expect(server.tokenProofs[1].payload.nonce).toBe('token-nonce');
    expect(server.resourceProofs[0].payload.nonce).toBeUndefined();
    expect(server.resourceProofs[1].payload.nonce).toBe('resource-nonce');

    const stolen = await fetch(server.resourceUrl, {
      method: 'POST',
      headers: { Authorization: `Bearer ${result.tokens.access_token}` },
      body: '{}',
    });
    expect(stolen.status).toBe(401);
  });

  it('completes the interactive callback on a different replica', async () => {
    server = await createDpopTestServer();
    const result = await interactive(server, true, new DpopSessionStore());
    connections.push(result.connection);

    expect(await result.connection.isConnected()).toBe(true);
    expect((await result.connection.fetchTools()).some((tool) => tool.name === 'echo')).toBe(true);
    expect(result.tokens.token_type).toBe('DPoP');
    expect(result.tokens.dpop_jkt).toBe(result.clientMetadata.dpop_jkt);
  });

  it('isolates DPoP keys by MCP server registration', async () => {
    server = await createDpopTestServer();
    const first = await interactive(server);
    const second = await interactive(server, true, undefined, 'strict-dpop-secondary');
    connections.push(first.connection, second.connection);

    expect(first.tokens.dpop_jkt).not.toBe(second.tokens.dpop_jkt);
    expect(new Set(server.tokenProofs.map((proof) => proof.jkt)).size).toBe(2);
    expect(await first.connection.isConnected()).toBe(true);
    expect(await second.connection.isConnected()).toBe(true);
    expect((await first.connection.fetchTools()).some((tool) => tool.name === 'echo')).toBe(true);
    expect((await second.connection.fetchTools()).some((tool) => tool.name === 'echo')).toBe(true);
  });

  it('refreshes with the original DPoP key and preserves token_type in storage', async () => {
    server = await createDpopTestServer();
    const initial = await interactive(server);
    await safeDisconnect(initial.connection);
    await MCPTokenStorage.storeTokens({
      userId: USER_ID,
      serverName: SERVER_NAME,
      tokens: { ...initial.tokens, expires_at: Date.now() - 1000 },
      ...initial.options.tokenMethods!,
      clientInfo: initial.clientInfo,
      metadata: initial.clientMetadata,
    });

    const connection = await MCPConnectionFactory.create(initial.basic, {
      ...initial.options,
      flowManager: createFlowManager(),
    });
    connections.push(connection);
    expect(await connection.isConnected()).toBe(true);
    expect(
      server.tokenRequests.filter((request) => request.grantType === 'refresh_token'),
    ).toHaveLength(1);
    expect(server.resourceProofs[server.resourceProofs.length - 1]?.payload.nonce).toBe(
      'resource-nonce',
    );
    expect(server.authorizationHeaders[server.authorizationHeaders.length - 1]).toMatch(/^DPoP /);
  });

  it('requires interactive reauthentication after losing the ephemeral key', async () => {
    server = await createDpopTestServer();
    const initial = await interactive(server);
    await safeDisconnect(initial.connection);
    initial.dpopSessions.clear();
    const oauthStart = jest.fn();
    const flowManager = createFlowManager();

    await expect(
      MCPConnectionFactory.create(initial.basic, {
        ...initial.options,
        flowManager,
        oauthStart,
        returnOnOAuth: true,
      }),
    ).rejects.toThrow('OAuth flow initiated');
    await flowManager.deleteFlow(MCPOAuthHandler.generateFlowId(USER_ID, SERVER_NAME), 'mcp_oauth');
    expect(oauthStart).toHaveBeenCalledTimes(1);
    expect(
      server.tokenRequests.filter((request) => request.grantType === 'refresh_token'),
    ).toHaveLength(0);
  });

  it('keeps existing Bearer OAuth servers compatible', async () => {
    server = await createDpopTestServer({ bearer: true });
    const result = await interactive(server, false);
    connections.push(result.connection);

    expect(await result.connection.isConnected()).toBe(true);
    expect(result.tokens.token_type).toBe('Bearer');
    expect(result.tokens.dpop_jkt).toBeUndefined();
    expect(server.tokenProofs).toHaveLength(0);
    expect(server.resourceProofs).toHaveLength(0);
    expect(server.authorizationHeaders[server.authorizationHeaders.length - 1]).toMatch(/^Bearer /);
  });
});
