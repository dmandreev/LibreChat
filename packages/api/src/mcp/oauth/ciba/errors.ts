export type CibaErrorCode =
  | 'authorization_pending'
  | 'slow_down'
  | 'access_denied'
  | 'expired_token'
  | 'invalid_grant'
  | 'cancelled'
  | 'invalid_response'
  | 'not_found'
  | 'conflict'
  | 'replay'
  | 'timeout'
  | 'unavailable'
  | 'unknown';

export class CibaError extends Error {
  public readonly code: CibaErrorCode;

  constructor(code: CibaErrorCode, message: string = code) {
    super(message);
    this.name = 'CibaError';
    this.code = code;
  }
}
