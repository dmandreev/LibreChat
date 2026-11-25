import { encryptV2 } from '@librechat/data-schemas';
import {
  assertDpopBindingMatchesConfig,
  createDpopBinding,
  recoverDpopSession,
  requireDpopSession,
  storedDpopBinding,
} from './profile';
import { DpopSessionStore } from './session';

jest.mock('@librechat/data-schemas', () => ({
  encryptV2: jest.fn(async (value: string) => `enc:${Buffer.from(value).toString('base64')}`),
  decryptV2: jest.fn(async (value: string) =>
    Buffer.from(value.replace(/^enc:/, ''), 'base64').toString('utf8'),
  ),
}));

const identity = {
  tenantId: 'tenant',
  userId: 'user',
  serverName: 'issuerd',
  clientId: 'client',
};

describe('DPoP profiles', () => {
  it('creates and reuses a binding for the exact registration scope', async () => {
    const sessions = new DpopSessionStore();
    const options = {
      sessions,
      identity,
      config: { dpop: { mode: 'required' as const } },
    };
    const first = await createDpopBinding(options);
    const second = await createDpopBinding(options);
    expect(first).toEqual(second);
    await expect(requireDpopSession(sessions, identity, first)).resolves.toBeDefined();
    expect(
      storedDpopBinding({ dpop_mode: 'required', dpop_alg: 'ES256', dpop_jkt: first?.thumbprint }),
    ).toEqual(first);
  });

  it('fails closed when the original ephemeral key is unavailable', async () => {
    const sessions = new DpopSessionStore();
    const binding = await createDpopBinding({
      sessions,
      identity,
      config: { dpop: { mode: 'required' } },
    });
    sessions.delete(identity);
    await expect(requireDpopSession(sessions, identity, binding)).rejects.toMatchObject({
      code: 'session_lost',
    });
    await expect(requireDpopSession(undefined, identity, binding)).rejects.toMatchObject({
      code: 'session_lost',
    });
  });

  it('rejects profile downgrades and Bearer credentials in required mode', () => {
    const binding = { mode: 'auto' as const, algorithm: 'ES256' as const, thumbprint: 'jkt' };
    expect(() => assertDpopBindingMatchesConfig(binding, { dpop: { mode: 'off' } })).toThrow(
      expect.objectContaining({ code: 'session_lost' }),
    );
    expect(() => assertDpopBindingMatchesConfig(undefined, { dpop: { mode: 'required' } })).toThrow(
      expect.objectContaining({ code: 'dpop_required' }),
    );
    expect(() => assertDpopBindingMatchesConfig(binding, { dpop: { mode: 'auto' } })).not.toThrow();
  });

  it('clears only the requested user/server scope', async () => {
    const sessions = new DpopSessionStore();
    await sessions.getOrCreate(identity);
    await sessions.getOrCreate({ ...identity, clientId: 'other-client' });
    await sessions.getOrCreate({ ...identity, userId: 'other-user' });
    expect(sessions.deleteScope(identity)).toBe(2);
    expect(await sessions.get(identity)).toBeUndefined();
    expect(await sessions.get({ ...identity, clientId: 'other-client' })).toBeUndefined();
    expect(await sessions.get({ ...identity, userId: 'other-user' })).toBeDefined();
  });

  it('clears every registration for a disconnected user without touching others', async () => {
    const sessions = new DpopSessionStore();
    await sessions.getOrCreate(identity);
    await sessions.getOrCreate({ ...identity, clientId: 'other-client' });
    await sessions.getOrCreate({ ...identity, userId: 'other-user' });
    expect(sessions.deleteUser(identity)).toBe(2);
    expect(await sessions.get(identity)).toBeUndefined();
    expect(await sessions.get({ ...identity, clientId: 'other-client' })).toBeUndefined();
    expect(await sessions.get({ ...identity, userId: 'other-user' })).toBeDefined();
  });

  describe('replica recovery', () => {
    it('restores an encrypted flow key on another replica', async () => {
      const source = new DpopSessionStore();
      const target = new DpopSessionStore();
      const original = await source.getOrCreate(identity);
      const binding = {
        mode: 'required' as const,
        algorithm: 'ES256' as const,
        thumbprint: original.thumbprint,
      };
      const encrypted = await encryptV2(original.exportPrivateJwk());

      const recovered = await recoverDpopSession(target, identity, binding, encrypted);
      expect(recovered?.thumbprint).toBe(original.thumbprint);
      expect(await target.get(identity)).toBe(recovered);
    });

    it('does not overwrite a newer session with an older flow key', async () => {
      const source = new DpopSessionStore();
      const target = new DpopSessionStore();
      const original = await source.getOrCreate(identity);
      const binding = {
        mode: 'required' as const,
        algorithm: 'ES256' as const,
        thumbprint: original.thumbprint,
      };
      const encrypted = await encryptV2(original.exportPrivateJwk());
      const newer = await target.getOrCreate(identity);

      const recovered = await recoverDpopSession(target, identity, binding, encrypted);
      expect(recovered?.thumbprint).toBe(original.thumbprint);
      expect(await target.get(identity)).toBe(newer);
    });
  });
});
