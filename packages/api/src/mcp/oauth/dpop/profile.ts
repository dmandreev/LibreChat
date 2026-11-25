import { decryptV2 } from '@librechat/data-schemas';
import type {
  DpopBinding,
  DpopConfig,
  DpopResourceMetadata,
  DpopServerMetadata,
  DpopSessionIdentity,
} from './types';
import type { DpopSession, DpopSessionStore } from './session';
import { DpopSession as Session } from './session';
import { resolveDpopPolicy } from './metadata';
import { DpopError } from './errors';

interface DpopProfileOptions {
  sessions?: DpopSessionStore;
  identity: DpopSessionIdentity;
  config?: DpopConfig;
  serverMetadata?: DpopServerMetadata;
  resourceMetadata?: DpopResourceMetadata;
}

export async function createDpopBinding({
  sessions,
  identity,
  config,
  serverMetadata,
  resourceMetadata,
}: DpopProfileOptions): Promise<DpopBinding | undefined> {
  const policy = resolveDpopPolicy({
    mode: config?.dpop?.mode,
    algorithm: config?.dpop?.alg,
    serverMetadata,
    resourceMetadata,
  });
  if (!policy.enabled) {
    return undefined;
  }
  if (!sessions) {
    throw new DpopError('session_lost', 'DPoP session storage is unavailable');
  }
  const session = await sessions.getOrCreate({ ...identity, algorithm: policy.algorithm });
  return {
    mode: config?.dpop?.mode ?? 'off',
    algorithm: policy.algorithm,
    thumbprint: session.thumbprint,
  };
}

export async function requireDpopSession(
  sessions: DpopSessionStore | undefined,
  identity: DpopSessionIdentity,
  binding?: DpopBinding,
): Promise<DpopSession | undefined> {
  if (!binding) {
    return undefined;
  }
  if (!sessions) {
    throw new DpopError('session_lost', 'DPoP session storage is unavailable');
  }
  const session = await sessions.get({ ...identity, algorithm: binding.algorithm });
  if (!session || session.thumbprint !== binding.thumbprint) {
    throw new DpopError(
      'session_lost',
      'The DPoP key for this authorization is unavailable; interactive reauthentication is required',
    );
  }
  return session;
}

export async function recoverDpopSession(
  sessions: DpopSessionStore | undefined,
  identity: DpopSessionIdentity,
  binding: DpopBinding | undefined,
  encryptedKey?: string,
): Promise<DpopSession | undefined> {
  try {
    return await requireDpopSession(sessions, identity, binding);
  } catch (error) {
    if (
      !(error instanceof DpopError) ||
      error.code !== 'session_lost' ||
      !binding ||
      !encryptedKey
    ) {
      throw error;
    }
    try {
      const session = Session.fromPrivateJwk(await decryptV2(encryptedKey));
      if (session.thumbprint !== binding.thumbprint) {
        throw new DpopError(
          'session_lost',
          'The recovered DPoP key does not match the authorization binding',
        );
      }
      await sessions?.adopt({ ...identity, algorithm: binding.algorithm }, session);
      return session;
    } catch (recoveryError) {
      if (recoveryError instanceof DpopError) {
        throw recoveryError;
      }
      throw new DpopError(
        'session_lost',
        'The DPoP key for this authorization cannot be restored; interactive reauthentication is required',
      );
    }
  }
}

export function storedDpopBinding(metadata?: Record<string, unknown>): DpopBinding | undefined {
  if (!metadata) {
    return undefined;
  }
  const mode = metadata.dpop_mode;
  const algorithm = metadata.dpop_alg;
  const thumbprint = metadata.dpop_jkt;
  if (mode === undefined && algorithm === undefined && thumbprint === undefined) {
    return undefined;
  }
  if (
    (mode !== 'off' && mode !== 'auto' && mode !== 'required') ||
    algorithm !== 'ES256' ||
    typeof thumbprint !== 'string' ||
    thumbprint.length === 0
  ) {
    throw new DpopError(
      'session_lost',
      'Stored DPoP binding metadata is incomplete; interactive reauthentication is required',
    );
  }
  return { mode, algorithm, thumbprint };
}

export function assertDpopBindingMatchesConfig(
  binding: DpopBinding | undefined,
  config?: DpopConfig,
): void {
  const mode = config?.dpop?.mode ?? 'off';
  const algorithm = config?.dpop?.alg ?? 'ES256';
  if (binding && (mode === 'off' || binding.algorithm !== algorithm)) {
    throw new DpopError(
      'session_lost',
      'The OAuth DPoP profile changed; interactive reauthentication is required',
    );
  }
  if (!binding && mode === 'required') {
    throw new DpopError(
      'dpop_required',
      'The OAuth profile requires DPoP but stored credentials are Bearer credentials',
    );
  }
}
