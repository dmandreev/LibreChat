import { z } from 'zod';
import * as http from 'http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { createHash, createPublicKey, createVerify, randomUUID } from 'crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { JsonWebKey } from 'crypto';
import { getFreePort, trackSockets } from './oauthTestServer';

const TOKEN_NONCE = 'token-nonce';
const RESOURCE_NONCE = 'resource-nonce';

interface Proof {
  jkt: string;
  payload: {
    jti: string;
    htm: string;
    htu: string;
    iat: number;
    ath?: string;
    nonce?: string;
  };
}

export interface DpopTestServer {
  url: string;
  resourceUrl: string;
  close: () => Promise<void>;
  issuedTokens: Set<string>;
  tokenRequests: Array<{ grantType: string | null }>;
  tokenProofs: Proof[];
  resourceProofs: Proof[];
  authorizationHeaders: Array<string | undefined>;
}

function decodeProof(proof: string): {
  header: { typ: string; alg: string; jwk: JsonWebKey };
  payload: Proof['payload'];
} {
  const [header, payload] = proof.split('.');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
  };
}

function verifySignature(proof: string, header: JsonWebKey): boolean {
  const [encodedHeader, payload, signature] = proof.split('.');
  const key = createPublicKey({ key: header, format: 'jwk' });
  return createVerify('sha256')
    .update(`${encodedHeader}.${payload}`)
    .verify({ key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
}

function thumbprint(jwk: JsonWebKey): string {
  return createHash('sha256')
    .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
    .digest('base64url');
}

function accessTokenHash(token: string): string {
  return createHash('sha256').update(token).digest('base64url');
}

export async function createDpopTestServer({ bearer = false } = {}): Promise<DpopTestServer> {
  const issuedTokens = new Set<string>();
  const boundJkts = new Map<string, string>();
  const refreshJkts = new Map<string, string>();
  const authCodes = new Set<string>();
  const usedJtis = new Set<string>();
  const tokenRequests: DpopTestServer['tokenRequests'] = [];
  const tokenProofs: Proof[] = [];
  const resourceProofs: Proof[] = [];
  const authorizationHeaders: DpopTestServer['authorizationHeaders'] = [];
  const sessions = new Map<string, StreamableHTTPServerTransport>();
  let port = 0;
  const base = () => `http://127.0.0.1:${port}`;

  const json = (res: http.ServerResponse, status: number, body: object, headers = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    res.end(JSON.stringify(body));
  };

  const verifyProof = (
    req: http.IncomingMessage,
    expectedNonce: string,
    accessToken?: string,
  ): Proof | null => {
    const encoded = req.headers.dpop;
    if (typeof encoded !== 'string') {
      return null;
    }
    try {
      const { header, payload } = decodeProof(encoded);
      const htu = `${base()}${req.url}`;
      if (
        header.typ !== 'dpop+jwt' ||
        header.alg !== 'ES256' ||
        payload.htm !== req.method ||
        payload.htu !== htu ||
        Math.abs(Date.now() / 1000 - payload.iat) > 120 ||
        !verifySignature(encoded, header.jwk)
      ) {
        return null;
      }
      const replayKey = `${req.url}:${payload.jti}`;
      if (usedJtis.has(replayKey)) {
        return null;
      }
      usedJtis.add(replayKey);
      if (accessToken && payload.ath !== accessTokenHash(accessToken)) {
        return null;
      }
      const proof = { jkt: thumbprint(header.jwk), payload };
      if (payload.nonce !== expectedNonce) {
        return { ...proof, payload: { ...payload, nonce: undefined } };
      }
      return proof;
    } catch {
      return null;
    }
  };

  const httpServer = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', `http://${req.headers.host}`);
    if (url.pathname === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
      json(res, 200, {
        issuer: base(),
        authorization_endpoint: `${base()}/authorize`,
        token_endpoint: `${base()}/token`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['none'],
        code_challenge_methods_supported: ['S256'],
        ...(bearer ? {} : { dpop_signing_alg_values_supported: ['ES256'] }),
      });
      return;
    }
    if (url.pathname === '/.well-known/oauth-protected-resource' && req.method === 'GET') {
      json(res, 200, {
        resource: `${base()}/`,
        authorization_servers: [base()],
        scopes_supported: ['read'],
        ...(bearer ? {} : { dpop_bound_access_tokens_required: true }),
      });
      return;
    }
    if (url.pathname === '/authorize' && req.method === 'GET') {
      const code = randomUUID();
      authCodes.add(code);
      res.writeHead(302, {
        Location: `${url.searchParams.get('redirect_uri')}?code=${code}&state=${url.searchParams.get('state')}`,
      });
      res.end();
      return;
    }
    if (url.pathname === '/token' && req.method === 'POST') {
      const chunks: Uint8Array[] = [];
      for await (const chunk of req) chunks.push(chunk as Uint8Array);
      const params = new URLSearchParams(Buffer.concat(chunks).toString());
      const grantType = params.get('grant_type');
      tokenRequests.push({ grantType });
      let proof: Proof | null = null;
      if (!bearer) {
        proof = verifyProof(req, TOKEN_NONCE);
        if (!proof) {
          json(res, 400, { error: 'invalid_dpop_proof' });
          return;
        }
        tokenProofs.push(proof);
        if (proof.payload.nonce !== TOKEN_NONCE) {
          json(res, 400, { error: 'use_dpop_nonce' }, { 'DPoP-Nonce': TOKEN_NONCE });
          return;
        }
      }
      if (grantType === 'authorization_code') {
        const code = params.get('code');
        if (!code || !authCodes.delete(code)) {
          json(res, 400, { error: 'invalid_grant' });
          return;
        }
      } else if (grantType === 'refresh_token') {
        const refresh = params.get('refresh_token') ?? '';
        if (!refreshJkts.has(refresh) || (!bearer && refreshJkts.get(refresh) !== proof?.jkt)) {
          json(res, 400, { error: 'invalid_grant' });
          return;
        }
      } else {
        json(res, 400, { error: 'unsupported_grant_type' });
        return;
      }
      const accessToken = randomUUID();
      issuedTokens.add(accessToken);
      const jkt = bearer
        ? 'bearer'
        : (proof?.jkt ?? refreshJkts.get(params.get('refresh_token') ?? ''));
      boundJkts.set(accessToken, jkt!);
      const refreshToken = randomUUID();
      refreshJkts.set(refreshToken, jkt!);
      json(res, 200, {
        access_token: accessToken,
        token_type: bearer ? 'Bearer' : 'DPoP',
        expires_in: 300,
        refresh_token: refreshToken,
        scope: 'read',
      });
      return;
    }

    const token = (req.headers.authorization ?? '').replace(/^DPoP |^Bearer /, '');
    authorizationHeaders.push(req.headers.authorization);
    if (!issuedTokens.has(token)) {
      json(res, 401, { error: 'invalid_token' });
      return;
    }
    if (!bearer) {
      if (req.headers.authorization !== `DPoP ${token}`) {
        json(res, 401, { error: 'invalid_token' });
        return;
      }
      const proof = verifyProof(req, RESOURCE_NONCE, token);
      if (!proof) {
        json(res, 401, { error: 'invalid_dpop_proof' });
        return;
      }
      resourceProofs.push(proof);
      if (proof.payload.nonce !== RESOURCE_NONCE) {
        res.writeHead(401, {
          'Content-Type': 'application/json',
          'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
          'DPoP-Nonce': RESOURCE_NONCE,
        });
        res.end(JSON.stringify({ error: 'use_dpop_nonce' }));
        return;
      }
      if (proof.jkt !== boundJkts.get(token)) {
        json(res, 401, { error: 'invalid_dpop_proof' });
        return;
      }
    } else if (req.headers.authorization !== `Bearer ${token}`) {
      json(res, 401, { error: 'invalid_token' });
      return;
    }

    const sid = req.headers['mcp-session-id'] as string | undefined;
    let transport = sid ? sessions.get(sid) : undefined;
    if (!transport) {
      transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID() });
      const mcp = new McpServer({ name: 'dpop-test-server', version: '0.0.1' });
      mcp.registerTool('echo', { inputSchema: { message: z.string() } }, async (args) => ({
        content: [{ type: 'text' as const, text: `echo: ${args.message}` }],
      }));
      await mcp.connect(transport);
    }
    await transport.handleRequest(req, res);
    if (transport.sessionId && !sessions.has(transport.sessionId)) {
      sessions.set(transport.sessionId, transport);
      transport.onclose = () => sessions.delete(transport!.sessionId!);
    }
  });

  const destroySockets = trackSockets(httpServer);
  port = await getFreePort();
  await new Promise<void>((resolve) => httpServer.listen(port, '127.0.0.1', resolve));
  return {
    url: `${base()}/`,
    resourceUrl: `${base()}/`,
    close: async () => {
      const closing = [...sessions.values()].map((transport) =>
        transport.close().catch(() => undefined),
      );
      sessions.clear();
      await Promise.all(closing);
      await destroySockets();
    },
    issuedTokens,
    tokenRequests,
    tokenProofs,
    resourceProofs,
    authorizationHeaders,
  };
}
