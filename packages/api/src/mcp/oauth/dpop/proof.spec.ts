import { createHash, createPublicKey, createVerify } from 'crypto';
import type { JsonWebKey } from 'crypto';
import type { DpopPublicJwk } from './types';
import { canonicalDpopUrl, dpopJwkThumbprint } from './proof';
import { DpopSession, DpopSessionStore } from './session';

function decode(proof: string): {
  header: { typ: string; alg: string; jwk: DpopPublicJwk };
  payload: Record<string, string | number>;
} {
  const [header, payload] = proof.split('.');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString('utf8')),
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
  };
}

function verify(proof: string): boolean {
  const [header, payload, signature] = proof.split('.');
  const { jwk } = decode(proof).header;
  const key = createPublicKey({ key: jwk as JsonWebKey, format: 'jwk' });
  return createVerify('sha256')
    .update(`${header}.${payload}`)
    .verify({ key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
}

describe('DPoP proofs', () => {
  it('creates a signed ES256 proof with canonical htu, ath, iat and unique jti', async () => {
    const session = await DpopSession.create();
    const options = {
      url: 'https://mcp.example.com:443/realm/mcp?next=/private#fragment',
      method: 'post',
      accessToken: 'access-token',
      nonce: 'server-nonce',
    };
    const before = Math.floor(Date.now() / 1000);
    const first = await session.createProof(options);
    const second = await session.createProof(options);
    const { header, payload } = decode(first);

    expect(verify(first)).toBe(true);
    expect(header).toEqual({ typ: 'dpop+jwt', alg: 'ES256', jwk: session.getPublicJwk() });
    expect(header.jwk).not.toHaveProperty('d');
    expect(payload).toEqual({
      jti: expect.any(String),
      htm: 'POST',
      htu: 'https://mcp.example.com/realm/mcp',
      iat: expect.any(Number),
      ath: createHash('sha256').update('access-token').digest('base64url'),
      nonce: 'server-nonce',
    });
    expect(Number(payload.iat)).toBeGreaterThanOrEqual(before);
    expect(Number(payload.iat)).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
    expect(decode(second).payload.jti).not.toBe(payload.jti);
    expect(canonicalDpopUrl(options.url)).toBe(payload.htu);
  });

  it('rejects non-HTTP targets and credential-bearing URLs', async () => {
    const session = await DpopSession.create();
    await expect(session.createProof({ url: 'file:///tmp/token' })).rejects.toMatchObject({
      code: 'invalid_url',
    });
    await expect(
      session.createProof({ url: 'https://user:secret@mcp.example.com/mcp' }),
    ).rejects.toMatchObject({ code: 'invalid_url' });
  });

  it('computes the RFC 7638 thumbprint from public members only', async () => {
    const session = await DpopSession.create();
    const jwk = session.getPublicJwk();
    const expected = createHash('sha256')
      .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
      .digest('base64url');
    expect(session.thumbprint).toBe(expected);
    expect(dpopJwkThumbprint(jwk)).toBe(expected);
  });

  it('round-trips the private JWK without changing the binding or signature', async () => {
    const session = await DpopSession.create();
    const restored = DpopSession.fromPrivateJwk(session.exportPrivateJwk());
    expect(restored.thumbprint).toBe(session.thumbprint);
    const proof = await restored.createProof({
      url: 'https://mcp.example.com/mcp',
      method: 'POST',
    });
    expect(verify(proof)).toBe(true);
  });
});

describe('DpopSessionStore', () => {
  it('scopes keys by tenant, user, server, client registration and algorithm', async () => {
    const store = new DpopSessionStore();
    const identity = {
      tenantId: 'tenant-a',
      userId: 'user-a',
      serverName: 'issuerd',
      clientId: 'client-a',
    };
    const [first, concurrent] = await Promise.all([
      store.getOrCreate(identity),
      store.getOrCreate(identity),
    ]);
    const otherUser = await store.getOrCreate({ ...identity, userId: 'user-b' });
    const otherServer = await store.getOrCreate({ ...identity, serverName: 'other' });
    const otherClient = await store.getOrCreate({ ...identity, clientId: 'client-b' });
    const otherTenant = await store.getOrCreate({ ...identity, tenantId: 'tenant-b' });

    expect(concurrent).toBe(first);
    expect(new Set([first, otherUser, otherServer, otherClient, otherTenant]).size).toBe(5);
    expect(
      new Set([first, otherUser, otherServer, otherClient, otherTenant].map((s) => s.thumbprint))
        .size,
    ).toBe(5);
    await expect(store.get(identity)).resolves.toBe(first);
    expect(store.delete(identity)).toBe(true);
    expect(await store.getOrCreate(identity)).not.toBe(first);
  });

  it('evicts the least recently used idle session and preserves active sessions', async () => {
    let now = 0;
    const clock = jest.spyOn(Date, 'now').mockImplementation(() => ++now);
    try {
      const store = new DpopSessionStore({ maxSessions: 2 });
      const identity = {
        tenantId: 'tenant-a',
        userId: 'user-a',
        serverName: 'issuerd',
        clientId: 'client-a',
      };
      const first = await store.getOrCreate(identity);
      const second = await store.getOrCreate({ ...identity, userId: 'user-b' });
      await first.createProof({ url: 'https://mcp.example.com/mcp' });
      const third = await store.getOrCreate({ ...identity, userId: 'user-c' });

      expect(await store.get({ ...identity, userId: 'user-b' })).toBeUndefined();
      expect(await store.get(identity)).toBe(first);
      expect(await store.get({ ...identity, userId: 'user-c' })).toBe(third);
      expect(second).not.toBe(first);
    } finally {
      clock.mockRestore();
    }
  });
});
