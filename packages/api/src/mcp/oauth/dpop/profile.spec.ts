import {
  assertDpopBindingMatchesConfig,
  createDpopBinding,
  requireDpopSession,
  storedDpopBinding,
} from './profile';
import { DpopSessionStore } from './session';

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
});
