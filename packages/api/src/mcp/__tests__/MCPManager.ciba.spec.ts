import { createServer } from 'http';
import type { CibaOperationStore } from '@librechat/data-schemas';
import type { IUser } from '@librechat/data-schemas';
import type { AddressInfo } from 'net';
import type { CibaStartOperation } from '../oauth/ciba';
import type * as t from '../types';
import { CibaService, IssuerdStepUpRequiredError } from '../oauth/ciba';
import { MCPServersRegistry } from '../registry/MCPServersRegistry';
import { MCPManager } from '../MCPManager';

describe('MCPManager CIBA request policy', () => {
  let server: ReturnType<typeof createServer>;
  let base: string;
  let requests: number;
  let store: CibaOperationStore;
  let manager: MCPManager;

  beforeAll(async () => {
    server = createServer((req, res) => {
      requests++;
      if (req.url === '/redirect') {
        res.writeHead(302, { Location: '/ciba' }).end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ auth_req_id: 'request', expires_in: 300 }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  });

  beforeEach(() => {
    requests = 0;
    store = {
      getByOperation: jest.fn(async () => null),
      create: jest.fn(async () => ({ ok: false, error: { code: 'secret_payload' } })),
    } as unknown as CibaOperationStore;
    manager = new MCPManager(undefined, undefined, undefined, store);
    jest.restoreAllMocks();
  });

  function allow(allowedAddresses: string[] | null) {
    jest.spyOn(MCPServersRegistry, 'getInstance').mockReturnValue({
      resolveAllowlists: jest.fn(async () => ({
        allowedDomains: null,
        allowedAddresses,
        useSSRFProtection: true,
      })),
    } as unknown as MCPServersRegistry);
  }

  function input(path = '/ciba'): CibaStartOperation {
    return {
      userId: 'user',
      serverName: 'test',
      tool: 'users_delete',
      operationId: 'operation',
      subject: 'subject',
      arguments: {},
      cibaEndpoint: `${base}${path}`,
      tokenEndpoint: `${base}/token`,
      scope: 'openid mcp:step_up',
      loginHint: 'user',
      bindingMessage: 'Delete',
      resource: 'https://mcp.example.test/mcp',
    };
  }

  async function start(path?: string) {
    const config = {
      type: 'streamable-http',
      url: 'https://mcp.example.test/mcp',
      oauth: { client_id: 'client', ciba: { enabled: true } },
    } as t.MCPOptions;
    const user = { id: 'user', username: 'user', role: 'USER' } as IUser;
    const service = await (
      manager as unknown as {
        createCibaService(
          connection: undefined,
          config: t.MCPOptions,
          user: IUser,
        ): Promise<CibaService>;
      }
    ).createCibaService(undefined, config, user);
    return service.start(input(path));
  }

  it('rejects a private CIBA endpoint before any network request', async () => {
    allow(null);
    await expect(start()).resolves.toMatchObject({ status: 'unavailable' });
    expect(requests).toBe(0);
    expect(store.create).not.toHaveBeenCalled();
  });

  it('allows an explicitly permitted lab endpoint', async () => {
    allow([`127.0.0.1:${new URL(base).port}`]);
    await expect(start()).resolves.toMatchObject({ status: 'conflict' });
    expect(requests).toBe(1);
    expect(store.create).toHaveBeenCalledTimes(1);
  });

  it('does not follow a provider redirect', async () => {
    allow([`127.0.0.1:${new URL(base).port}`]);
    await expect(start('/redirect')).resolves.toMatchObject({ status: 'unavailable' });
    expect(requests).toBe(1);
  });

  it('applies the shorter configured approval timeout', async () => {
    allow(null);
    const started = jest
      .spyOn(CibaService.prototype, 'start')
      .mockResolvedValue({ status: 'unknown' });
    const token = `header.${Buffer.from(JSON.stringify({ sub: 'subject' })).toString('base64url')}.signature`;
    const connection = {
      getOAuthAccessToken: () => token,
      getDpopSession: () => undefined,
      setStepUpPending: jest.fn(),
      setAuthorizationHeader: jest.fn(),
    };
    const user = { id: 'user', username: 'user', openidId: 'subject', role: 'USER' } as IUser;
    const error = new IssuerdStepUpRequiredError({
      operationId: 'operation',
      bindingMessage: 'Delete',
      backchannelAuthenticationEndpoint: 'https://as.example.test/ciba',
      resource: 'https://mcp.example.test/mcp',
      expiresIn: 300,
    });
    await expect(
      (
        manager as unknown as {
          handleStepUp(input: Record<string, unknown>): Promise<unknown>;
        }
      ).handleStepUp({
        error,
        connection,
        config: {
          type: 'streamable-http',
          url: 'https://mcp.example.test/mcp',
          oauth: {
            client_id: 'client',
            authorization_url: 'https://as.example.test/auth',
            token_url: 'https://as.example.test/token',
            ciba: { enabled: true, approvalTimeoutMs: 1000 },
          },
        },
        user,
        serverName: 'test',
        toolName: 'users_delete',
        toolArguments: {},
        requestTool: jest.fn(),
        oauthStart: jest.fn(),
      }),
    ).rejects.toMatchObject({ code: 'unknown' });
    expect(started).toHaveBeenCalledWith(expect.objectContaining({ approvalTimeoutMs: 1000 }));
  });
});
