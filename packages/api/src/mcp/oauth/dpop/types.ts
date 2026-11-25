import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport';
import type { KeyObject } from 'crypto';

export type DpopAlgorithm = 'ES256';
export type DpopMode = 'off' | 'auto' | 'required';
export type DpopNonceSlot = 'token' | 'resource';

export interface DpopPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface DpopPrivateJwk extends DpopPublicJwk {
  d: string;
}

export interface DpopKeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
  publicJwk: DpopPublicJwk;
}

export interface DpopSessionIdentity {
  userId: string;
  serverName: string;
  clientId: string;
  tenantId?: string;
  algorithm?: DpopAlgorithm;
}

export interface DpopProofOptions {
  url: string | URL;
  method?: string;
  accessToken?: string;
  nonce?: string;
}

export interface DpopServerMetadata {
  dpop_signing_alg_values_supported?: string[];
}

export interface DpopResourceMetadata {
  dpop_bound_access_tokens_required?: boolean;
}

export interface DpopPolicy {
  enabled: boolean;
  algorithm: DpopAlgorithm;
}

export interface DpopConfig {
  dpop?: {
    mode?: DpopMode;
    alg?: DpopAlgorithm;
  };
}

export interface DpopBinding {
  mode: DpopMode;
  algorithm: DpopAlgorithm;
  thumbprint: string;
}

export interface DpopFetchOptions {
  session: DpopProofProvider;
  nonceSlot: DpopNonceSlot;
  fetchFn?: FetchLike;
  accessToken?: string | (() => string | Promise<string>);
}

export interface DpopProofProvider {
  createProof(options: DpopProofOptions): Promise<string>;
  getNonce(slot: DpopNonceSlot, url: string | URL): string | undefined;
  setNonce(slot: DpopNonceSlot, url: string | URL, nonce: string): void;
}
