import { createServer } from 'http';
import { createHash, createPublicKey, createVerify, randomUUID } from 'crypto';
import type { JsonWebKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { DpopPublicJwk } from './types';
import { assertDpopTokenType } from './metadata';
import { dpopJwkThumbprint } from './proof';
import { createDpopFetch } from './fetch';
import { DpopSession } from './session';

interface Proof {
  header: { typ: string; alg: string; jwk: DpopPublicJwk };
  payload: {
    jti: string;
    htm: string;
    htu: string;
    iat: number;
    ath?: string;
    nonce?: string;
  };
}

function decode(proof: string): Proof {
  const [header, payload] = proof.split('.');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
  };
}

function verifySignature(proof: string, decoded: Proof): boolean {
  const [header, payload, signature] = proof.split('.');
  const key = createPublicKey({ key: decoded.header.jwk as JsonWebKey, format: 'jwk' });
  return createVerify('sha256')
    .update(`${header}.${payload}`)
    .verify({ key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
}

function ath(token: string): string {
  return createHash('sha256').update(token).digest('base64url');
}

describe('DPoP fetch against a strict AS/RS', () => {
  const tokenNonce = 'token-nonce';
  const resourceNonce = 'resource-nonce';
  const accessToken = randomUUID();
  const usedJtis = new Set<string>();
  let server: ReturnType<typeof createServer>;
  let base: string;
  let boundJkt: string;
  let tokenProofs: Proof[];
  let resourceProofs: Proof[];
  let finalResourceProof: string;

  function verifyProof(
    proof: string,
    request: { method?: string; url?: string },
    expectedNonce?: string,
  ): Proof {
    const decoded = decode(proof);
    const htu = `${base}${request.url}`;
    if (
      decoded.header.typ !== 'dpop+jwt' ||
      decoded.header.alg !== 'ES256' ||
      decoded.payload.htm !== request.method ||
      decoded.payload.htu !== htu ||
      Math.abs(Date.now() / 1000 - decoded.payload.iat) > 60 ||
      !verifySignature(proof, decoded)
    ) {
      throw new Error('invalid proof');
    }
    if (expectedNonce !== undefined && decoded.payload.nonce !== expectedNonce) {
      throw new Error('invalid nonce');
    }
    const replayKey = `${request.url}:${decoded.payload.jti}`;
    if (usedJtis.has(replayKey)) {
      throw new Error('proof replay');
    }
    usedJtis.add(replayKey);
    return decoded;
  }

  function json(
    response: import('http').ServerResponse,
    status: number,
    body: object,
    headers = {},
  ) {
    response.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    response.end(JSON.stringify(body));
  }

  beforeAll(async () => {
    server = createServer((request, response) => {
      void (async () => {
        for await (const _ of request) {
          // Drain the request before answering.
        }
        const proof = request.headers.dpop;
        if (request.url === '/token') {
          if (typeof proof !== 'string') {
            json(response, 400, { error: 'invalid_dpop_proof' });
            return;
          }
          let decoded: Proof;
          try {
            decoded = verifyProof(proof, request);
          } catch {
            json(response, 400, { error: 'invalid_dpop_proof' });
            return;
          }
          tokenProofs.push(decoded);
          if (decoded.payload.nonce !== tokenNonce) {
            json(response, 400, { error: 'use_dpop_nonce' }, { 'DPoP-Nonce': tokenNonce });
            return;
          }
          if (decoded.payload.ath !== undefined) {
            json(response, 400, { error: 'invalid_dpop_proof' });
            return;
          }
          boundJkt = dpopJwkThumbprint(decoded.header.jwk);
          json(response, 200, {
            access_token: accessToken,
            token_type: 'DPoP',
            expires_in: 300,
          });
          return;
        }
        if (request.url === '/mcp') {
          if (request.headers.authorization !== `DPoP ${accessToken}`) {
            json(response, 401, { error: 'invalid_token' });
            return;
          }
          if (typeof proof !== 'string') {
            json(response, 401, { error: 'invalid_dpop_proof' });
            return;
          }
          let decoded: Proof;
          try {
            decoded = verifyProof(proof, request);
          } catch {
            json(response, 401, { error: 'invalid_dpop_proof' });
            return;
          }
          resourceProofs.push(decoded);
          if (decoded.payload.nonce !== resourceNonce) {
            response.writeHead(401, {
              'Content-Type': 'application/json',
              'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
              'DPoP-Nonce': resourceNonce,
            });
            response.end(JSON.stringify({ error: 'use_dpop_nonce' }));
            return;
          }
          if (
            decoded.payload.ath !== ath(accessToken) ||
            dpopJwkThumbprint(decoded.header.jwk) !== boundJkt
          ) {
            json(response, 401, { error: 'invalid_dpop_proof' });
            return;
          }
          finalResourceProof = proof;
          json(response, 200, { result: { tools: [{ name: 'users_search' }] } });
          return;
        }
        json(response, 404, { error: 'not_found' });
      })().catch(() => {
        if (!response.headersSent) {
          json(response, 500, { error: 'server_error' });
        } else {
          response.end();
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  });

  beforeEach(() => {
    usedJtis.clear();
    tokenProofs = [];
    resourceProofs = [];
    finalResourceProof = '';
  });

  it('binds token issuance and resource access to one key with independent nonce slots', async () => {
    const session = await DpopSession.create();
    const tokenFetch = createDpopFetch({ session, nonceSlot: 'token' });
    const tokenResponse = await tokenFetch(`${base}/token`, {
      method: 'POST',
      body: 'grant_type=authorization_code',
    });
    const tokens = (await tokenResponse.json()) as { access_token: string; token_type: string };
    assertDpopTokenType(tokens.token_type);

    const resourceFetch = createDpopFetch({
      session,
      nonceSlot: 'resource',
      accessToken: tokens.access_token,
    });
    const read = await resourceFetch(`${base}/mcp`, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });

    expect(read.status).toBe(200);
    expect(tokenProofs).toHaveLength(2);
    expect(resourceProofs).toHaveLength(2);
    expect(tokenProofs[0].payload.nonce).toBeUndefined();
    expect(tokenProofs[1].payload.nonce).toBe(tokenNonce);
    expect(resourceProofs[0].payload.nonce).toBeUndefined();
    expect(resourceProofs[1].payload.nonce).toBe(resourceNonce);
    expect(tokenProofs[1].payload.jti).not.toBe(tokenProofs[0].payload.jti);
    expect(resourceProofs[1].payload.jti).not.toBe(resourceProofs[0].payload.jti);
    expect(boundJkt).toBe(session.thumbprint);

    const bearer = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(bearer.status).toBe(401);

    const replay = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { Authorization: `DPoP ${tokens.access_token}`, DPoP: finalResourceProof },
    });
    expect(replay.status).toBe(401);
  });
});

describe('DPoP nonce retry boundaries', () => {
  it('retries once with a new proof and never downgrades to Bearer', async () => {
    const session = await DpopSession.create();
    const proofs: string[] = [];
    const fetchFn = jest.fn(async (_url: string | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      proofs.push(headers.get('DPoP')!);
      expect(headers.get('Authorization')).toBe('DPoP token');
      return new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', 'DPoP-Nonce': `nonce-${proofs.length}` },
      });
    });
    const response = await createDpopFetch({
      session,
      nonceSlot: 'token',
      fetchFn,
      accessToken: 'token',
    })('https://as.example.com/token', { method: 'POST', body: 'grant_type=refresh_token' });

    expect(response.status).toBe(400);
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(proofs[0]).not.toBe(proofs[1]);
    expect(decode(proofs[1]).payload.nonce).toBe('nonce-1');
  });

  it('does not retry a streaming request body', async () => {
    const session = await DpopSession.create();
    const fetchFn = jest.fn(
      async () =>
        new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', 'DPoP-Nonce': 'next' },
        }),
    );
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('request'));
        controller.close();
      },
    });
    await expect(
      createDpopFetch({ session, nonceSlot: 'resource', fetchFn })('https://mcp.example.com/mcp', {
        method: 'POST',
        body,
      }),
    ).rejects.toMatchObject({ code: 'nonce_retry_unavailable' });
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });
});
