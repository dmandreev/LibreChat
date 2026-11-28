import type { IUser } from '@librechat/data-schemas';
import { resolveOAuthScope } from '../scope';

function token(claims: Record<string, unknown>): string {
  return `header.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.signature`;
}

function user(access: string): IUser {
  return {
    id: 'local-user',
    openidId: 'subject',
    federatedTokens: { access_token: access },
  } as IUser;
}

const oauth = {
  scope: 'openid mcp:read',
  scope_claims: {
    source: 'access_token' as const,
    claim: 'realm_access.roles',
    mapping: {
      'mcp-admin': 'openid mcp:read mcp:write',
      'mcp-observer': 'openid mcp:read',
    },
  },
};

describe('OAuth claim-scoped profiles', () => {
  it('maps only explicitly authorized realm roles and unions their scopes', () => {
    const access = token({
      realm_access: { roles: ['mcp-admin', 'mcp-observer'] },
      exp: 4102444800,
    });
    expect(resolveOAuthScope(oauth, user(access))).toBe('openid mcp:read mcp:write');
  });

  it.each([
    ['mcp-observer', 'openid mcp:read'],
    ['unrelated-role', 'openid mcp:read'],
  ])('keeps the read-only fallback for %s', (role, expected) => {
    const access = token({ realm_access: { roles: [role] }, exp: 4102444800 });
    expect(resolveOAuthScope(oauth, user(access))).toBe(expected);
  });

  it('fails closed to the fallback for missing, expired or opaque tokens', () => {
    expect(resolveOAuthScope(oauth, user('opaque'))).toBe('openid mcp:read');
    expect(
      resolveOAuthScope(oauth, user(token({ realm_access: { roles: ['mcp-admin'] }, exp: 1 }))),
    ).toBe('openid mcp:read');
    expect(resolveOAuthScope(oauth, user(token({ realm_access: { roles: ['mcp-admin'] } })))).toBe(
      'openid mcp:read',
    );
  });

  it('does not elevate a broader configured fallback beyond the common mapped scopes', () => {
    const broad = { ...oauth, scope: 'openid mcp:read mcp:write' };
    expect(resolveOAuthScope(broad, user('opaque'))).toBe('openid mcp:read');
    expect(
      resolveOAuthScope(
        broad,
        user(token({ realm_access: { roles: ['unrelated-role'] }, exp: 4102444800 })),
      ),
    ).toBe('openid mcp:read');
    expect(
      resolveOAuthScope(
        {
          ...broad,
          scope_claims: {
            ...broad.scope_claims,
            mapping: { reader: 'openid mcp:read', writer: 'openid mcp:write' },
          },
        },
        user('opaque'),
      ),
    ).toBe('openid');
  });

  it('preserves ordinary scope selection when claim mapping is absent', () => {
    expect(resolveOAuthScope({ scope: 'openid profile' }, user('opaque'))).toBe('openid profile');
  });
});
