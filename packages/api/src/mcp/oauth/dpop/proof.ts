import { promisify } from 'util';
import { createHash, createPrivateKey, createPublicKey, generateKeyPair, sign } from 'crypto';
import type { JsonWebKey } from 'crypto';
import type { DpopKeyPair, DpopPrivateJwk, DpopProofOptions, DpopPublicJwk } from './types';
import { DpopError } from './errors';

const generateKeyPairAsync = promisify(generateKeyPair);

export function canonicalDpopUrl(input: string | URL): string {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new DpopError('invalid_url', 'DPoP target must be an absolute HTTP(S) URL');
  }
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.username.length > 0 ||
    url.password.length > 0
  ) {
    throw new DpopError('invalid_url', 'DPoP target must be an absolute HTTP(S) URL');
  }
  url.search = '';
  url.hash = '';
  return url.href;
}

export function dpopAccessTokenHash(accessToken: string): string {
  return createHash('sha256').update(accessToken, 'utf8').digest('base64url');
}

export function dpopJwkThumbprint(jwk: DpopPublicJwk): string {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

export async function generateDpopKeyPair(): Promise<DpopKeyPair> {
  const { publicKey, privateKey } = await generateKeyPairAsync('ec', { namedCurve: 'P-256' });
  const exported = publicKey.export({ format: 'jwk' }) as Partial<DpopPublicJwk>;
  if (
    exported.kty !== 'EC' ||
    exported.crv !== 'P-256' ||
    typeof exported.x !== 'string' ||
    typeof exported.y !== 'string'
  ) {
    throw new DpopError('invalid_key', 'Unable to create a supported DPoP key');
  }
  return {
    publicKey,
    privateKey,
    publicJwk: { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y },
  };
}

export function exportDpopPrivateJwk(keys: DpopKeyPair): string {
  const exported = keys.privateKey.export({ format: 'jwk' }) as Partial<DpopPrivateJwk>;
  if (
    exported.kty !== 'EC' ||
    exported.crv !== 'P-256' ||
    typeof exported.x !== 'string' ||
    typeof exported.y !== 'string' ||
    typeof exported.d !== 'string'
  ) {
    throw new DpopError('invalid_key', 'Unable to export the DPoP key');
  }
  return JSON.stringify({
    kty: exported.kty,
    crv: exported.crv,
    x: exported.x,
    y: exported.y,
    d: exported.d,
  });
}

export function importDpopPrivateJwk(value: string): DpopKeyPair {
  let parsed: Partial<DpopPrivateJwk>;
  try {
    parsed = JSON.parse(value) as Partial<DpopPrivateJwk>;
  } catch {
    throw new DpopError('invalid_key', 'Unable to restore the DPoP key');
  }
  if (
    parsed.kty !== 'EC' ||
    parsed.crv !== 'P-256' ||
    typeof parsed.x !== 'string' ||
    typeof parsed.y !== 'string' ||
    typeof parsed.d !== 'string'
  ) {
    throw new DpopError('invalid_key', 'Unable to restore the DPoP key');
  }
  const privateKey = createPrivateKey({ key: parsed as JsonWebKey, format: 'jwk' });
  const publicKey = createPublicKey(privateKey);
  return {
    publicKey,
    privateKey,
    publicJwk: { kty: 'EC', crv: 'P-256', x: parsed.x, y: parsed.y },
  };
}

export async function createDpopProof(
  keys: DpopKeyPair,
  options: DpopProofOptions & { iat: number; jti: string },
): Promise<string> {
  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: keys.publicJwk,
  };
  const payload: Record<string, string | number> = {
    jti: options.jti,
    htm: (options.method ?? 'GET').toUpperCase(),
    htu: canonicalDpopUrl(options.url),
    iat: options.iat,
  };
  if (options.accessToken !== undefined) {
    payload.ath = dpopAccessTokenHash(options.accessToken);
  }
  if (options.nonce !== undefined) {
    payload.nonce = options.nonce;
  }
  const encode = (value: unknown): string =>
    Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  const input = `${encode(header)}.${encode(payload)}`;
  const signature = sign('sha256', Buffer.from(input), {
    key: keys.privateKey,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  return `${input}.${signature}`;
}
