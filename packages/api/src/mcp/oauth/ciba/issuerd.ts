import { TokenExchangeMethodEnum } from 'librechat-data-provider';
import type { CibaApprovedOperation } from './types';
import type { MCPOptions } from '../../types';
import { CibaError } from './errors';

export const ISSUERD_STEP_UP_SCOPE = 'openid mcp:step_up';
export const ISSUERD_MAX_PENDING_SECONDS = 300;
export const ISSUERD_MAX_GRANT_SECONDS = 120;

export interface IssuerdStepUpChallenge {
  operationId: string;
  bindingMessage: string;
  backchannelAuthenticationEndpoint: string;
  resource: string;
  expiresIn: number;
}

export class IssuerdStepUpRequiredError extends Error {
  public readonly challenge: IssuerdStepUpChallenge;

  constructor(challenge: IssuerdStepUpChallenge) {
    super('Strict operation requires fresh exact-operation approval');
    this.name = 'IssuerdStepUpRequiredError';
    this.challenge = challenge;
  }
}

export function issuerdCibaEndpoint(oauth: MCPOptions['oauth']): string {
  if (oauth?.ciba?.endpoint) {
    return oauth.ciba.endpoint;
  }
  if (!oauth?.authorization_url) {
    throw new CibaError('unknown', 'Issuerd CIBA endpoint is not configured');
  }
  return new URL('ext/ciba/auth', oauth.authorization_url).href;
}

export function parseStepUpChallenge(
  value: unknown,
  expected: { cibaEndpoint: string; resource: string },
): IssuerdStepUpChallenge | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  const body = value as Record<string, unknown>;
  if (body.error !== 'step_up_required') {
    return undefined;
  }
  if (
    body.backchannel_authentication_endpoint !== expected.cibaEndpoint ||
    body.resource !== expected.resource ||
    body.required_scope !== ISSUERD_STEP_UP_SCOPE ||
    typeof body.operation_id !== 'string' ||
    !body.operation_id ||
    typeof body.binding_message !== 'string' ||
    !body.binding_message ||
    !Number.isSafeInteger(body.expires_in) ||
    Number(body.expires_in) <= 0 ||
    Number(body.expires_in) > ISSUERD_MAX_PENDING_SECONDS
  ) {
    throw new CibaError('unknown', 'Issuerd returned an invalid step-up challenge');
  }
  return {
    operationId: body.operation_id,
    bindingMessage: body.binding_message,
    backchannelAuthenticationEndpoint: expected.cibaEndpoint,
    resource: expected.resource,
    expiresIn: Number(body.expires_in),
  };
}

export function validateStepUpGrant(grant: CibaApprovedOperation): void {
  if (
    grant.tokenType.toLowerCase() !== 'dpop' ||
    grant.scope !== ISSUERD_STEP_UP_SCOPE ||
    grant.refreshToken !== undefined ||
    !Number.isSafeInteger(grant.expiresIn) ||
    grant.expiresIn <= 0 ||
    grant.expiresIn > ISSUERD_MAX_GRANT_SECONDS
  ) {
    throw new CibaError('unknown', 'Issuerd returned an invalid step-up grant');
  }
}

export function issuerdSubject(accessToken: string | undefined, expected: string): string {
  let payload: unknown;
  try {
    const parts = accessToken?.split('.') ?? [];
    if (parts.length !== 3) throw new Error('not a JWT');
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw new CibaError('unknown', 'Issuerd OAuth subject is unavailable');
  }
  const subject =
    payload && typeof payload === 'object' && !Array.isArray(payload)
      ? (payload as Record<string, unknown>).sub
      : undefined;
  if (typeof subject !== 'string' || !subject || subject !== expected) {
    throw new CibaError('unknown', 'Issuerd OAuth subject does not match the current user');
  }
  return subject;
}

export function issuerdClientAuthMethod(
  oauth: MCPOptions['oauth'],
): 'client_secret_basic' | 'client_secret_post' | 'none' {
  if (oauth?.token_exchange_method === TokenExchangeMethodEnum.BasicAuthHeader) {
    return 'client_secret_basic';
  }
  if (oauth?.token_exchange_method === TokenExchangeMethodEnum.DefaultPost) {
    return 'client_secret_post';
  }
  return oauth?.client_secret ? 'client_secret_basic' : 'none';
}

export function issuerdReturnTo(oauth: MCPOptions['oauth']): string | undefined {
  const value = oauth?.ciba?.return_to;
  if (!value) {
    return undefined;
  }
  const url = new URL(value);
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
    throw new CibaError('unknown', 'CIBA return_to must be an exact HTTP(S) target');
  }
  return url.href;
}

export function issuerdApprovalUrl(oauth: MCPOptions['oauth'], value: string): string {
  let approval: URL;
  try {
    approval = new URL(value);
  } catch {
    throw new CibaError('invalid_response', 'Issuerd returned an invalid approval URL');
  }
  const endpoint = new URL(issuerdCibaEndpoint(oauth));
  const expected = [new URL('approval', endpoint)];
  const template = oauth?.ciba?.approvalUrlTemplate;
  if (template) {
    let configured: URL;
    try {
      configured = new URL(template.replace(/\{auth_req_id\}|%7Bauth_req_id%7D/i, 'request'));
    } catch {
      throw new CibaError('invalid_response', 'CIBA approval URL template is invalid');
    }
    if (
      (configured.protocol !== 'https:' && configured.protocol !== 'http:') ||
      configured.username ||
      configured.password ||
      configured.hash
    ) {
      throw new CibaError('invalid_response', 'CIBA approval URL template is invalid');
    }
    expected.push(configured);
  }
  if (
    (approval.protocol !== 'https:' && approval.protocol !== 'http:') ||
    approval.username ||
    approval.password ||
    approval.hash ||
    !expected.some(
      (target) => approval.origin === target.origin && approval.pathname === target.pathname,
    )
  ) {
    throw new CibaError('invalid_response', 'Issuerd returned an unexpected approval URL');
  }
  return approval.href;
}
