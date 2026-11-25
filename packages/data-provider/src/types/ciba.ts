export interface CibaApprovalView {
  id: string;
  serverName: string;
  state:
    | 'requires_approval'
    | 'pending'
    | 'approved'
    | 'executing'
    | 'denied'
    | 'expired'
    | 'completed'
    | 'unknown'
    | 'cancelled';
  operationId: string;
  tool: string;
  subject: string;
  bindingMessage: string;
  arguments: unknown;
  approvalUrl?: string;
  expiresAt: number;
}

const SECRET_KEYS = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'privatekey',
  'clientsecret',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'apikey',
  'credential',
  'credentials',
  'dpopproof',
  'authorization',
  'cookie',
]);
const TEXT_KEYS = [
  'operationId',
  'authReqId',
  'auth_req_id',
  'password',
  'passwd',
  'secret',
  'token',
  'privateKey',
  'private_key',
  'clientSecret',
  'client_secret',
  'accessToken',
  'access_token',
  'refreshToken',
  'refresh_token',
  'idToken',
  'id_token',
  'apiKey',
  'api_key',
  'credential',
  'credentials',
  'dpopProof',
  'dpop_proof',
  'authorization',
  'cookie',
];

function normalized(key: string): string {
  return key.replace(/[-_]/g, '').toLowerCase();
}

export function containsCibaSecrets(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some(containsCibaSecrets);
  }
  if (!value || typeof value !== 'object') {
    return false;
  }
  return Object.entries(value).some(
    ([key, nested]) => SECRET_KEYS.has(normalized(key)) || containsCibaSecrets(nested),
  );
}

export function redactCibaArguments(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redactCibaArguments);
  }
  if (!value || typeof value !== 'object') {
    return value;
  }
  return Object.fromEntries(
    Object.entries(value).map(([key, nested]) => [
      key,
      SECRET_KEYS.has(normalized(key)) ? '[redacted]' : redactCibaArguments(nested),
    ]),
  );
}

export function redactCibaText(value: string): string {
  const fields = new RegExp(
    `("(?:${TEXT_KEYS.join('|')})"\\s*:\\s*)("(?:\\\\.|[^"\\\\])*"|[^,}\\]]+)`,
    'g',
  );
  return value.replace(fields, '$1"[redacted]"');
}
