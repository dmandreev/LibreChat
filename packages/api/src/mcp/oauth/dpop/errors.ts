export type DpopErrorCode =
  | 'dpop_required'
  | 'invalid_key'
  | 'invalid_url'
  | 'nonce_retry_unavailable'
  | 'token_type_mismatch'
  | 'unsupported_algorithm';

export class DpopError extends Error {
  public readonly code: DpopErrorCode;

  constructor(code: DpopErrorCode, message: string) {
    super(message);
    this.name = 'DpopError';
    this.code = code;
  }
}
