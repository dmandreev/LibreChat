import { containsCibaSecrets, redactCibaArguments, redactCibaText } from './ciba';

describe('CIBA secret handling', () => {
  it('detects secret-bearing arguments recursively, including camelCase keys', () => {
    expect(containsCibaSecrets({ outer: { password: 'secret' } })).toBe(true);
    expect(containsCibaSecrets({ clientSecret: 'secret' })).toBe(true);
    expect(containsCibaSecrets({ privateKey: 'secret' })).toBe(true);
    expect(containsCibaSecrets({ id: 'target', confirmation: 'DELETE' })).toBe(false);
  });

  it('redacts only secret fields in the approval projection', () => {
    expect(
      redactCibaArguments({
        id: 'target',
        confirmation: 'DELETE',
        credentials: { clientSecret: 'secret', label: 'safe-label' },
      }),
    ).toEqual({
      id: 'target',
      confirmation: 'DELETE',
      credentials: '[redacted]',
    });
  });

  it('redacts secret values and provider request identifiers in telemetry text', () => {
    const text = JSON.stringify({
      ciba: {
        operationId: 'provider-operation',
        arguments: { id: 'target', password: 'secret', confirmation: 'DELETE' },
      },
    });
    const redacted = redactCibaText(text);
    expect(redacted).not.toContain('provider-operation');
    expect(redacted).not.toContain('secret');
    expect(redacted).toContain('target');
    expect(redacted).toContain('DELETE');
    expect(redacted).toContain('[redacted]');
  });
});
