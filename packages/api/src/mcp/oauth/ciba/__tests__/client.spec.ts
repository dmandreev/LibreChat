import { canonicalArguments, hashArguments } from '../canonical';
import { discoverCiba } from '../discovery';
import { DpopSession } from '../../dpop';
import { CibaClient } from '../client';

const startInput = {
  cibaEndpoint: 'https://idp.example.test/ciba',
  tokenEndpoint: 'https://idp.example.test/token',
  scope: 'openid mcp:step_up',
  loginHint: 'subject',
  bindingMessage: 'Delete',
  resource: 'https://mcp.example.test/mcp',
};

describe('CIBA argument canonicalization and discovery', () => {
  it('sorts nested object keys without changing array order', () => {
    expect(canonicalArguments({ z: 1, a: { z: 2, a: 3 }, list: [2, 1] })).toBe(
      '{"a":{"a":3,"z":2},"list":[2,1],"z":1}',
    );
    expect(hashArguments({ a: 1, z: 2 })).toBe(hashArguments({ z: 2, a: 1 }));
  });

  it('requires CIBA poll discovery and absolute HTTP(S) endpoints', () => {
    expect(
      discoverCiba({
        backchannel_authentication_endpoint: 'https://idp.example.test/ciba',
        token_endpoint: 'https://idp.example.test/token',
        grant_types_supported: ['urn:openid:params:grant-type:ciba'],
        backchannel_token_delivery_modes_supported: ['poll'],
      }),
    ).toEqual({
      cibaEndpoint: 'https://idp.example.test/ciba',
      tokenEndpoint: 'https://idp.example.test/token',
    });
    expect(() =>
      discoverCiba({
        backchannel_authentication_endpoint: 'not a URL',
        token_endpoint: 'https://idp.example.test/token',
      }),
    ).toThrow(expect.objectContaining({ code: 'invalid_response' }));
    expect(() =>
      discoverCiba({
        backchannel_authentication_endpoint: 'https://idp.example.test/ciba',
        token_endpoint: 'https://idp.example.test/token',
        grant_types_supported: ['authorization_code'],
      }),
    ).toThrow(expect.objectContaining({ code: 'unknown' }));
    expect(() =>
      discoverCiba({
        backchannel_authentication_endpoint: 'https://idp.example.test/ciba',
        token_endpoint: 'https://idp.example.test/token',
        backchannel_token_delivery_modes_supported: ['push'],
      }),
    ).toThrow(expect.objectContaining({ code: 'unknown' }));
  });
});

describe('CIBA client boundaries', () => {
  it('rejects reserved provider parameters before any request', async () => {
    const fetchFn = jest.fn();
    const client = new CibaClient({ clientId: 'client', fetchFn });
    await expect(
      client.start({ ...startInput, parameters: { auth_req_id: 'forged' } }),
    ).rejects.toMatchObject({
      code: 'invalid_response',
    });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it.each(['scope', 'resource', 'login_hint', 'binding_message'])(
    'rejects an overridden exact-operation parameter: %s',
    async (key) => {
      const fetchFn = jest.fn();
      const client = new CibaClient({ clientId: 'client', fetchFn });
      await expect(
        client.start({ ...startInput, parameters: { [key]: 'forged' } }),
      ).rejects.toMatchObject({ code: 'invalid_response' });
      expect(fetchFn).not.toHaveBeenCalled();
    },
  );

  it('uses client_secret_basic and the five-second default interval', async () => {
    const fetchFn = jest.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ auth_req_id: 'request', interval: 0, expires_in: 300 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    const client = new CibaClient({ clientId: 'client', clientSecret: 'secret', fetchFn });
    await expect(client.start(startInput)).resolves.toMatchObject({
      authReqId: 'request',
      intervalMs: 5000,
      expiresIn: 300,
    });
    const [, init] = fetchFn.mock.calls[0];
    const headers = new Headers(init?.headers);
    expect(headers.get('authorization')).toMatch(/^Basic /);
    expect(String(init?.body)).not.toContain('client_id=');
  });

  it('renders the approval URL template only when the IdP omits approval_url', async () => {
    const fetchFn = jest.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ auth_req_id: 'request', expires_in: 300 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    const client = new CibaClient({ clientId: 'client', clientSecret: 'secret', fetchFn });
    const approvalUrlTemplate = 'https://approval.example/approve?auth_req_id={auth_req_id}';
    await expect(client.start({ ...startInput, approvalUrlTemplate })).resolves.toMatchObject({
      approvalUrl: 'https://approval.example/approve?auth_req_id=request',
    });
  });

  it('accepts a URL-encoded approval URL template placeholder', async () => {
    const fetchFn = jest.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ auth_req_id: 'request', expires_in: 300 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    const client = new CibaClient({ clientId: 'client', clientSecret: 'secret', fetchFn });
    await expect(
      client.start({
        ...startInput,
        approvalUrlTemplate: 'https://approval.example/approve?auth_req_id=%7Bauth_req_id%7D',
      }),
    ).resolves.toMatchObject({
      approvalUrl: 'https://approval.example/approve?auth_req_id=request',
    });
  });

  it('prefers the IdP-provided approval_url over the configured template', async () => {
    const fetchFn = jest.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response(
          JSON.stringify({
            auth_req_id: 'request',
            expires_in: 300,
            approval_url: 'https://idp.example/approve',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    );
    const client = new CibaClient({ clientId: 'client', clientSecret: 'secret', fetchFn });
    await expect(
      client.start({
        ...startInput,
        approvalUrlTemplate: 'https://approval.example/approve?auth_req_id={auth_req_id}',
      }),
    ).resolves.toMatchObject({ approvalUrl: 'https://idp.example/approve' });
  });

  it('supports provider-specific form authentication only for initiation', async () => {
    const fetchFn = jest.fn(
      async (_url: string | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ auth_req_id: 'request', expires_in: 300 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    const client = new CibaClient({ clientId: 'client', clientSecret: 'secret', fetchFn });
    await client.start({ ...startInput, startAuthMethod: 'client_secret_post' });
    const [, init] = fetchFn.mock.calls[0];
    expect(new Headers(init?.headers).has('authorization')).toBe(false);
    expect(String(init?.body)).toContain('client_id=client');
    expect(String(init?.body)).toContain('client_secret=secret');
  });

  it('does not accept a Bearer token when DPoP is required', async () => {
    const session = await DpopSession.create();
    const fetchFn = jest.fn(
      async () =>
        new Response(
          JSON.stringify({
            access_token: 'access',
            token_type: 'Bearer',
            expires_in: 120,
            scope: 'openid mcp:step_up',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    );
    const client = new CibaClient({ clientId: 'client', dpopSession: session, fetchFn });
    await expect(
      client.poll({
        tokenEndpoint: startInput.tokenEndpoint,
        authReqId: 'request',
        resource: startInput.resource,
        scope: startInput.scope,
        intervalMs: 5000,
      }),
    ).resolves.toEqual({ kind: 'unknown' });
  });

  it('bounds a provider request with a safe timeout error', async () => {
    const fetchFn = jest.fn(
      (_url: string | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    );
    const client = new CibaClient({ clientId: 'client', fetchFn, requestTimeoutMs: 5 });
    await expect(client.start(startInput)).rejects.toMatchObject({ code: 'timeout' });
  });

  it('returns unavailable for a polling timeout and cancelled for caller cancellation', async () => {
    const fetchFn = jest.fn(
      (_url: string | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    );
    const controller = new AbortController();
    const client = new CibaClient({
      clientId: 'client',
      fetchFn,
      requestTimeoutMs: 5,
      signal: controller.signal,
    });
    await expect(
      client.poll({
        tokenEndpoint: startInput.tokenEndpoint,
        authReqId: 'request',
        resource: startInput.resource,
        scope: startInput.scope,
        intervalMs: 5000,
      }),
    ).resolves.toEqual({ kind: 'unavailable' });

    controller.abort();
    await expect(client.start(startInput)).rejects.toMatchObject({ code: 'cancelled' });
  });

  it('rejects an oversized response before buffering it', async () => {
    const client = new CibaClient({
      clientId: 'client',
      fetchFn: async () => new Response('x'.repeat(64 * 1024 + 1)),
    });
    await expect(client.start(startInput)).rejects.toMatchObject({ code: 'invalid_response' });
  });
});
