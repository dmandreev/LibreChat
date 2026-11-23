import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport';
import type { DpopFetchOptions } from './types';
import { DpopError } from './errors';

function canReplay(body: BodyInit | null | undefined): boolean {
  return (
    body == null ||
    typeof body === 'string' ||
    body instanceof URLSearchParams ||
    body instanceof Blob ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body)
  );
}

async function isNonceChallenge(response: Response): Promise<boolean> {
  const challenge = response.headers.get('www-authenticate') ?? '';
  if (/(?:^|[,\s"])error="?use_dpop_nonce"?/i.test(challenge)) {
    return true;
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return false;
  }
  try {
    const body = (await response.clone().json()) as { error?: unknown };
    return body.error === 'use_dpop_nonce';
  } catch {
    return false;
  }
}

export function createDpopFetch({
  session,
  nonceSlot,
  fetchFn = fetch,
  accessToken,
}: DpopFetchOptions): FetchLike {
  return async (input, init) => {
    const url = new URL(input);
    const method = (init?.method ?? 'GET').toUpperCase();
    const token = typeof accessToken === 'function' ? await accessToken() : accessToken;
    let nonce = session.getNonce(nonceSlot, url);

    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = new Headers(init?.headers);
      headers.set('DPoP', await session.createProof({ url, method, accessToken: token, nonce }));
      if (token !== undefined) {
        headers.set('Authorization', `DPoP ${token}`);
      }
      const response = await fetchFn(url, { ...init, method, headers });
      const nextNonce = response.headers.get('dpop-nonce');
      if (nextNonce) {
        session.setNonce(nonceSlot, url, nextNonce);
      }
      if (
        attempt === 0 &&
        nextNonce &&
        (response.status === 400 || response.status === 401) &&
        (await isNonceChallenge(response))
      ) {
        if (!canReplay(init?.body)) {
          await response.body?.cancel().catch(() => undefined);
          throw new DpopError(
            'nonce_retry_unavailable',
            'DPoP nonce retry requires a replayable request body',
          );
        }
        await response.body?.cancel().catch(() => undefined);
        nonce = nextNonce;
        continue;
      }
      return response;
    }
    throw new DpopError('nonce_retry_unavailable', 'DPoP nonce retry did not complete');
  };
}
