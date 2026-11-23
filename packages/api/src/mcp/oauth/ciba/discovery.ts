import type { CibaMetadata } from './types';
import { CibaError } from './errors';

const GRANT = 'urn:openid:params:grant-type:ciba';

export function discoverCiba(metadata: CibaMetadata): {
  cibaEndpoint: string;
  tokenEndpoint: string;
} {
  let cibaEndpoint: URL;
  let tokenEndpoint: URL;
  try {
    cibaEndpoint = new URL(metadata.backchannel_authentication_endpoint);
    tokenEndpoint = new URL(metadata.token_endpoint);
  } catch {
    throw new CibaError('invalid_response', 'CIBA endpoints must be absolute URLs');
  }
  if (
    (cibaEndpoint.protocol !== 'https:' && cibaEndpoint.protocol !== 'http:') ||
    (tokenEndpoint.protocol !== 'https:' && tokenEndpoint.protocol !== 'http:')
  ) {
    throw new CibaError('invalid_response', 'CIBA endpoints must use HTTP(S)');
  }
  if (metadata.grant_types_supported && !metadata.grant_types_supported.includes(GRANT)) {
    throw new CibaError('unknown', 'CIBA poll grant is not supported');
  }
  if (
    metadata.backchannel_token_delivery_modes_supported &&
    !metadata.backchannel_token_delivery_modes_supported.includes('poll')
  ) {
    throw new CibaError('unknown', 'CIBA poll delivery is not supported');
  }
  return { cibaEndpoint: cibaEndpoint.href, tokenEndpoint: tokenEndpoint.href };
}
