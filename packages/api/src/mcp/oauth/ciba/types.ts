import type { CibaOperationRecord, CibaOperationState } from '@librechat/data-schemas';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport';
import type { DpopSession } from '../dpop';

export interface CibaMetadata {
  backchannel_authentication_endpoint: string;
  token_endpoint: string;
  grant_types_supported?: string[];
  backchannel_token_delivery_modes_supported?: string[];
}

export interface CibaClientConfig {
  clientId: string;
  clientSecret?: string;
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  fetchFn?: FetchLike;
  requestTimeoutMs?: number;
  dpopSession?: DpopSession;
  signal?: AbortSignal;
}

export interface CibaStartInput {
  cibaEndpoint: string;
  tokenEndpoint: string;
  scope: string;
  loginHint: string;
  bindingMessage: string;
  resource: string;
  parameters?: Record<string, string>;
  startAuthMethod?: CibaClientConfig['tokenEndpointAuthMethod'];
  /** Fallback when the IdP does not return `approval_url`: rendered with the
   *  `{auth_req_id}` placeholder replaced by the issued request id. */
  approvalUrlTemplate?: string;
  /** Optional internal endpoint that binds the public request id to the exact channel operation. */
  approvalRegistrationEndpoint?: string;
}

export interface CibaStartResult {
  authReqId: string;
  approvalUrl?: string;
  intervalMs: number;
  expiresIn: number;
}

export interface CibaGrant {
  accessToken: string;
  tokenType: string;
  scope: string;
  expiresIn: number;
  refreshToken?: string;
}

export type CibaPollResult =
  | { kind: 'pending'; intervalMs: number }
  | { kind: 'approved'; grant: CibaGrant }
  | { kind: 'denied' }
  | { kind: 'expired' }
  | { kind: 'invalid_grant' }
  | { kind: 'unavailable' }
  | { kind: 'unknown' };

export interface CibaPollInput {
  tokenEndpoint: string;
  authReqId: string;
  resource: string;
  scope: string;
  intervalMs: number;
}

export interface CibaOperationView {
  id: string;
  serverName: string;
  state: CibaOperationState;
  operationId: string;
  tool: string;
  subject: string;
  bindingMessage: string;
  arguments: unknown;
  approvalUrl?: string;
  pollIntervalMs: number;
  expiresAt: Date;
}

export interface CibaStartOperation extends CibaStartInput {
  tenantId?: string;
  userId: string;
  serverName: string;
  tool: string;
  operationId: string;
  subject: string;
  arguments: unknown;
  approvalTimeoutMs?: number;
  maxGrantSeconds?: number;
}

export interface CibaApprovedOperation extends CibaGrant {
  id: string;
  operationId: string;
  subject: string;
  arguments: unknown;
  resource: string;
  cibaEndpoint: string;
}

export type CibaServiceResult =
  | {
      status:
        | 'requires_approval'
        | 'pending'
        | 'denied'
        | 'expired'
        | 'unknown'
        | 'cancelled'
        | 'not_found'
        | 'unavailable';
      operation?: CibaOperationView;
    }
  | { status: 'approved'; operation: CibaOperationView; grant: CibaApprovedOperation }
  | { status: 'completed'; operation: CibaOperationView; result: unknown }
  | { status: 'conflict' | 'replay'; operation?: CibaOperationView };

export type CibaOperation = CibaOperationRecord;
