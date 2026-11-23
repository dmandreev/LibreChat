import { assertDpopTokenType, resolveDpopPolicy } from './metadata';

describe('DPoP metadata', () => {
  it('preserves Bearer behavior by default', () => {
    expect(resolveDpopPolicy()).toEqual({ enabled: false, algorithm: 'ES256' });
    expect(
      resolveDpopPolicy({ serverMetadata: { dpop_signing_alg_values_supported: ['ES256'] } }),
    ).toEqual({
      enabled: false,
      algorithm: 'ES256',
    });
  });

  it('auto-enables advertised support and honors a resource requirement', () => {
    expect(
      resolveDpopPolicy({
        mode: 'auto',
        serverMetadata: { dpop_signing_alg_values_supported: ['ES256'] },
      }),
    ).toEqual({ enabled: true, algorithm: 'ES256' });
    expect(
      resolveDpopPolicy({
        mode: 'auto',
        resourceMetadata: { dpop_bound_access_tokens_required: true },
      }),
    ).toEqual({
      enabled: true,
      algorithm: 'ES256',
    });
  });

  it('fails closed for incompatible required profiles', () => {
    expect(() =>
      resolveDpopPolicy({ resourceMetadata: { dpop_bound_access_tokens_required: true } }),
    ).toThrow(expect.objectContaining({ code: 'dpop_required' }));
    expect(() =>
      resolveDpopPolicy({
        mode: 'required',
        serverMetadata: { dpop_signing_alg_values_supported: ['RS256'] },
      }),
    ).toThrow(expect.objectContaining({ code: 'unsupported_algorithm' }));
  });

  it('accepts only DPoP token responses for a DPoP session', () => {
    expect(() => assertDpopTokenType('DPoP')).not.toThrow();
    expect(() => assertDpopTokenType('dpop')).not.toThrow();
    expect(() => assertDpopTokenType('Bearer')).toThrow(
      expect.objectContaining({ code: 'token_type_mismatch' }),
    );
    expect(() => assertDpopTokenType(undefined)).toThrow(
      expect.objectContaining({ code: 'token_type_mismatch' }),
    );
  });
});
