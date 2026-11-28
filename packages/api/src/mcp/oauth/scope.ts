import type { MCPOptions } from 'librechat-data-provider';
import type { IUser } from '@librechat/data-schemas';

function claims(token: string | undefined): Record<string, unknown> | undefined {
  if (!token) return undefined;
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return undefined;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as unknown;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return undefined;
    const claims = payload as Record<string, unknown>;
    if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) return undefined;
    return claims;
  } catch {
    return undefined;
  }
}

function claim(claims: Record<string, unknown>, path: string): unknown {
  let value: unknown = claims;
  for (const part of path.split('.')) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
    value = (value as Record<string, unknown>)[part];
  }
  return value;
}

function scopeSet(value?: string): Set<string> {
  return new Set((value ?? '').split(/\s+/).filter(Boolean));
}

function intersect(left: Set<string>, right: Set<string>): Set<string> {
  return new Set([...left].filter((scope) => right.has(scope)));
}

function fallbackScopes(oauth: MCPOptions['oauth']): string | undefined {
  const configured = scopeSet(oauth?.scope);
  const mappings = Object.values(oauth?.scope_claims?.mapping ?? {}).map(scopeSet);
  if (!mappings.length) return undefined;
  const common = mappings.slice(1).reduce(intersect, mappings[0]);
  const scopes = intersect(configured, common);
  return scopes.size > 0 ? [...scopes].join(' ') : undefined;
}

export function resolveOAuthScope(oauth: MCPOptions['oauth'], user?: IUser): string | undefined {
  const mapping = oauth?.scope_claims;
  if (!mapping) return oauth?.scope;
  const tokens = user?.federatedTokens ?? user?.openidTokens;
  const token = mapping.source === 'id_token' ? tokens?.id_token : tokens?.access_token;
  const payload = claims(token);
  if (!payload) return fallbackScopes(oauth);
  const roles = claim(payload, mapping.claim);
  if (!Array.isArray(roles)) return fallbackScopes(oauth);
  const scopes = new Set<string>();
  for (const role of roles) {
    if (typeof role !== 'string') continue;
    const mapped = Object.prototype.hasOwnProperty.call(mapping.mapping, role)
      ? mapping.mapping[role]
      : undefined;
    for (const scope of mapped?.split(' ') ?? []) {
      if (scope) scopes.add(scope);
    }
  }
  return scopes.size > 0 ? [...scopes].join(' ') : fallbackScopes(oauth);
}
