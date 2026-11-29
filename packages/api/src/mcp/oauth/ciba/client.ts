import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport';
import type {
  CibaClientConfig,
  CibaPollInput,
  CibaPollResult,
  CibaStartInput,
  CibaStartResult,
} from './types';
import { assertDpopTokenType, createDpopFetch } from '../dpop';
import { CibaError } from './errors';

const MAX_BODY_BYTES = 64 * 1024;
const GRANT = 'urn:openid:params:grant-type:ciba';

async function readBody(response: Response): Promise<string> {
  if (!response.body) {
    return '';
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => undefined);
        throw new CibaError('invalid_response', 'CIBA response is too large');
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    reader.releaseLock();
  }
}

export class CibaClient {
  public readonly id: string;
  private readonly config: CibaClientConfig;
  private readonly fetchFn: FetchLike;
  private readonly timeoutMs: number;

  constructor(config: CibaClientConfig) {
    if (!config.clientId) {
      throw new CibaError('invalid_response', 'CIBA client_id is required');
    }
    this.id = config.clientId;
    this.config = config;
    this.fetchFn = config.dpopSession
      ? createDpopFetch({
          session: config.dpopSession,
          nonceSlot: 'token',
          fetchFn: config.fetchFn,
        })
      : (config.fetchFn ?? fetch);
    this.timeoutMs = config.requestTimeoutMs ?? 10000;
  }

  async start(input: CibaStartInput): Promise<CibaStartResult> {
    const body = new URLSearchParams({
      scope: input.scope,
      login_hint: input.loginHint,
      binding_message: input.bindingMessage,
      resource: input.resource,
    });
    for (const [key, value] of Object.entries(input.parameters ?? {})) {
      if (
        [
          'client_id',
          'client_secret',
          'grant_type',
          'auth_req_id',
          'scope',
          'resource',
          'login_hint',
          'binding_message',
        ].includes(key)
      ) {
        throw new CibaError('invalid_response', `CIBA parameter ${key} is reserved`);
      }
      body.set(key, value);
    }
    const { status, body: response } = await this.post(
      input.cibaEndpoint,
      body,
      input.startAuthMethod,
    );
    if (status !== 200) {
      throw this.failure(status, response);
    }
    if (
      typeof response.auth_req_id !== 'string' ||
      !response.auth_req_id ||
      !Number.isSafeInteger(response.expires_in) ||
      Number(response.expires_in) <= 0
    ) {
      throw new CibaError('invalid_response', 'CIBA initiation returned an invalid response');
    }
    const interval =
      typeof response.interval === 'number' &&
      Number.isFinite(response.interval) &&
      response.interval > 0
        ? response.interval
        : 5;
    if (input.approvalRegistrationEndpoint) {
      await this.register(input, response.auth_req_id);
    }
    let approvalUrl: string | undefined;
    if (typeof response.approval_url === 'string' && response.approval_url) {
      approvalUrl = response.approval_url;
    } else if (input.approvalUrlTemplate) {
      approvalUrl = input.approvalUrlTemplate.replace(
        /\{auth_req_id\}|%7Bauth_req_id%7D/i,
        encodeURIComponent(response.auth_req_id),
      );
    }
    return {
      authReqId: response.auth_req_id,
      ...(approvalUrl ? { approvalUrl } : {}),
      intervalMs: Math.max(5, interval) * 1000,
      expiresIn: Number(response.expires_in),
    };
  }

  private async register(input: CibaStartInput, authReqId: string): Promise<void> {
    const endpoint = new URL(input.approvalRegistrationEndpoint!);
    if (
      (endpoint.protocol !== 'https:' && endpoint.protocol !== 'http:') ||
      endpoint.username ||
      endpoint.password ||
      endpoint.hash
    ) {
      throw new CibaError('invalid_response', 'CIBA approval registration endpoint is invalid');
    }
    const body = new URLSearchParams({
      auth_req_id: authReqId,
      login_hint: input.loginHint,
      binding_message: input.bindingMessage,
      resource: input.resource,
      operation_id: input.parameters?.operation_id ?? '',
    });
    const { status, body: response } = await this.post(endpoint.href, body, 'client_secret_post');
    if (status !== 201) {
      throw this.failure(status, response);
    }
  }

  async poll(input: CibaPollInput): Promise<CibaPollResult> {
    const body = new URLSearchParams({
      grant_type: GRANT,
      auth_req_id: input.authReqId,
      resource: input.resource,
    });
    let status: number;
    let response: Record<string, unknown>;
    try {
      ({ status, body: response } = await this.post(input.tokenEndpoint, body));
    } catch (error) {
      if (error instanceof CibaError && error.code === 'timeout') {
        return { kind: 'unavailable' };
      }
      throw error;
    }
    if (status === 200) {
      if (
        typeof response.access_token !== 'string' ||
        !response.access_token ||
        typeof response.token_type !== 'string' ||
        !Number.isSafeInteger(response.expires_in) ||
        Number(response.expires_in) <= 0 ||
        (response.scope !== undefined && response.scope !== input.scope)
      ) {
        return { kind: 'unknown' };
      }
      if (this.config.dpopSession) {
        try {
          assertDpopTokenType(response.token_type);
        } catch {
          return { kind: 'unknown' };
        }
      }
      return {
        kind: 'approved',
        grant: {
          accessToken: response.access_token,
          tokenType: response.token_type,
          scope: response.scope ?? input.scope,
          expiresIn: Number(response.expires_in),
        },
      };
    }
    const code = response.error;
    if (code === 'authorization_pending') {
      return { kind: 'pending', intervalMs: input.intervalMs };
    }
    if (code === 'slow_down') {
      return { kind: 'pending', intervalMs: input.intervalMs + 5000 };
    }
    if (code === 'access_denied') {
      return { kind: 'denied' };
    }
    if (code === 'expired_token') {
      return { kind: 'expired' };
    }
    if (code === 'invalid_grant') {
      return { kind: 'invalid_grant' };
    }
    if (status === 408 || status === 429 || status >= 500) {
      return { kind: 'unavailable' };
    }
    return { kind: 'unknown' };
  }

  private failure(status: number, body: Record<string, unknown>): CibaError {
    if (status === 408 || status === 429 || status >= 500) {
      return new CibaError('unavailable');
    }
    if (body.error === 'access_denied') {
      return new CibaError('access_denied');
    }
    if (body.error === 'expired_token') {
      return new CibaError('expired_token');
    }
    if (body.error === 'invalid_grant') {
      return new CibaError('invalid_grant');
    }
    return new CibaError('unknown');
  }

  private async post(
    endpoint: string,
    body: URLSearchParams,
    override?: CibaClientConfig['tokenEndpointAuthMethod'],
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    const method =
      override ??
      this.config.tokenEndpointAuthMethod ??
      (this.config.clientSecret ? 'client_secret_basic' : 'none');
    if (method === 'client_secret_basic') {
      if (!this.config.clientSecret) {
        throw new CibaError('invalid_response', 'CIBA client secret is required');
      }
      headers.Authorization = `Basic ${Buffer.from(
        `${this.config.clientId}:${this.config.clientSecret}`,
      ).toString('base64')}`;
    } else if (method === 'client_secret_post') {
      if (!this.config.clientSecret) {
        throw new CibaError('invalid_response', 'CIBA client secret is required');
      }
      body.set('client_id', this.config.clientId);
      body.set('client_secret', this.config.clientSecret);
    } else {
      body.set('client_id', this.config.clientId);
    }
    if (this.config.signal?.aborted) {
      throw new CibaError('cancelled');
    }
    const controller = new AbortController();
    const onAbort = () => controller.abort(this.config.signal?.reason);
    this.config.signal?.addEventListener('abort', onAbort, { once: true });
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchFn(endpoint, {
        method: 'POST',
        headers,
        body,
        signal: controller.signal,
      });
      const text = await readBody(response);
      let parsed: Record<string, unknown> = {};
      if (text) {
        try {
          parsed = JSON.parse(text) as Record<string, unknown>;
        } catch {
          throw new CibaError('invalid_response', 'CIBA response is not JSON');
        }
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new CibaError('invalid_response', 'CIBA response is not an object');
      }
      return { status: response.status, body: parsed };
    } catch (error) {
      if (error instanceof CibaError) {
        throw error;
      }
      if (this.config.signal?.aborted) {
        throw new CibaError('cancelled');
      }
      if (controller.signal.aborted) {
        throw new CibaError('timeout');
      }
      throw new CibaError('unavailable');
    } finally {
      clearTimeout(timeout);
      this.config.signal?.removeEventListener('abort', onAbort);
    }
  }
}
