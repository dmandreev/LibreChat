import type {
  DpopAlgorithm,
  DpopMode,
  DpopPolicy,
  DpopResourceMetadata,
  DpopServerMetadata,
} from './types';
import { DpopError } from './errors';

interface DpopPolicyOptions {
  mode?: DpopMode;
  algorithm?: DpopAlgorithm;
  serverMetadata?: DpopServerMetadata;
  resourceMetadata?: DpopResourceMetadata;
}

export function resolveDpopPolicy({
  mode = 'off',
  algorithm = 'ES256',
  serverMetadata,
  resourceMetadata,
}: DpopPolicyOptions = {}): DpopPolicy {
  const required = resourceMetadata?.dpop_bound_access_tokens_required === true;
  const supported = serverMetadata?.dpop_signing_alg_values_supported;
  if (mode === 'off') {
    if (required) {
      throw new DpopError(
        'dpop_required',
        'The MCP resource requires DPoP but the OAuth profile disables it',
      );
    }
    return { enabled: false, algorithm };
  }
  if ((required || mode === 'required') && supported && !supported.includes(algorithm)) {
    throw new DpopError(
      'unsupported_algorithm',
      'The authorization server does not support the configured DPoP algorithm',
    );
  }
  return {
    enabled: mode === 'required' || required || supported?.includes(algorithm) === true,
    algorithm,
  };
}

export function assertDpopTokenType(tokenType: string | undefined): void {
  if (tokenType?.toLowerCase() !== 'dpop') {
    throw new DpopError(
      'token_type_mismatch',
      'The authorization server did not issue a DPoP-bound access token',
    );
  }
}
