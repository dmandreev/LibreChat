import { randomUUID } from 'crypto';
import type {
  DpopAlgorithm,
  DpopKeyPair,
  DpopNonceSlot,
  DpopProofOptions,
  DpopPublicJwk,
  DpopSessionIdentity,
} from './types';
import {
  createDpopProof,
  dpopJwkThumbprint,
  exportDpopPrivateJwk,
  generateDpopKeyPair,
  importDpopPrivateJwk,
} from './proof';

interface DpopSessionOptions {
  algorithm?: DpopAlgorithm;
}

export interface DpopSessionStoreOptions {
  maxSessions?: number;
}

export const DEFAULT_DPOP_MAX_SESSIONS = 256;

export class DpopSession {
  public readonly algorithm: DpopAlgorithm;
  public readonly thumbprint: string;
  private readonly keys: DpopKeyPair;
  private readonly nonces = new Map<string, string>();
  private lastUsed: number;

  private constructor(options: DpopSessionOptions, keys: DpopKeyPair) {
    this.algorithm = options.algorithm ?? 'ES256';
    this.keys = keys;
    this.thumbprint = dpopJwkThumbprint(keys.publicJwk);
    this.lastUsed = Date.now();
  }

  static async create(options: DpopSessionOptions = {}): Promise<DpopSession> {
    return new DpopSession(options, await generateDpopKeyPair());
  }

  static fromPrivateJwk(value: string, options: DpopSessionOptions = {}): DpopSession {
    return new DpopSession(options, importDpopPrivateJwk(value));
  }

  exportPrivateJwk(): string {
    return exportDpopPrivateJwk(this.keys);
  }

  getPublicJwk(): DpopPublicJwk {
    return { ...this.keys.publicJwk };
  }

  getLastUsed(): number {
    return this.lastUsed;
  }

  touch(): void {
    this.lastUsed = Date.now();
  }

  async createProof(options: DpopProofOptions): Promise<string> {
    this.touch();
    return createDpopProof(this.keys, {
      ...options,
      iat: Math.floor(Date.now() / 1000),
      jti: randomUUID(),
    });
  }

  getNonce(slot: DpopNonceSlot, url: string | URL): string | undefined {
    return this.nonces.get(this.nonceKey(slot, url));
  }

  setNonce(slot: DpopNonceSlot, url: string | URL, nonce: string): void {
    this.nonces.set(this.nonceKey(slot, url), nonce);
  }

  clearNonces(): void {
    this.nonces.clear();
  }

  private nonceKey(slot: DpopNonceSlot, input: string | URL): string {
    return `${slot}:${new URL(input).origin}`;
  }
}

function identityKey(identity: DpopSessionIdentity): string {
  return JSON.stringify([
    identity.tenantId ?? '',
    identity.userId,
    identity.serverName,
    identity.clientId,
    identity.algorithm ?? 'ES256',
  ]);
}

export class DpopSessionStore {
  private readonly sessions = new Map<string, Promise<DpopSession>>();
  private readonly maxSessions: number;

  constructor(options: DpopSessionStoreOptions = {}) {
    this.maxSessions = options.maxSessions ?? DEFAULT_DPOP_MAX_SESSIONS;
    if (!Number.isSafeInteger(this.maxSessions) || this.maxSessions < 1) {
      throw new RangeError('DPoP maxSessions must be a positive integer');
    }
  }

  async getOrCreate(identity: DpopSessionIdentity): Promise<DpopSession> {
    const key = identityKey(identity);
    let session = this.sessions.get(key);
    let created = false;
    if (!session) {
      created = true;
      session = DpopSession.create({ algorithm: identity.algorithm });
      this.sessions.set(key, session);
    }
    try {
      const result = await session;
      result.touch();
      if (created) {
        await this.evict(key);
      }
      return result;
    } catch (error) {
      if (this.sessions.get(key) === session) {
        this.sessions.delete(key);
      }
      throw error;
    }
  }

  async get(identity: DpopSessionIdentity): Promise<DpopSession | undefined> {
    const pending = this.sessions.get(identityKey(identity));
    if (!pending) {
      return undefined;
    }
    const session = await pending;
    session.touch();
    return session;
  }

  async adopt(identity: DpopSessionIdentity, session: DpopSession): Promise<void> {
    const key = identityKey(identity);
    if (this.sessions.has(key)) {
      return;
    }
    session.touch();
    this.sessions.set(key, Promise.resolve(session));
    await this.evict(key);
  }

  delete(identity: DpopSessionIdentity): boolean {
    return this.sessions.delete(identityKey(identity));
  }

  deleteUser(identity: Pick<DpopSessionIdentity, 'userId' | 'tenantId'>): number {
    let deleted = 0;
    for (const key of this.sessions.keys()) {
      const [tenantId, userId] = JSON.parse(key) as string[];
      if (tenantId === (identity.tenantId ?? '') && userId === identity.userId) {
        this.sessions.delete(key);
        deleted++;
      }
    }
    return deleted;
  }

  deleteScope(identity: Pick<DpopSessionIdentity, 'userId' | 'serverName' | 'tenantId'>): number {
    let deleted = 0;
    for (const key of this.sessions.keys()) {
      const [tenantId, userId, serverName] = JSON.parse(key) as string[];
      if (
        tenantId === (identity.tenantId ?? '') &&
        userId === identity.userId &&
        serverName === identity.serverName
      ) {
        this.sessions.delete(key);
        deleted++;
      }
    }
    return deleted;
  }

  clear(): void {
    this.sessions.clear();
  }

  private async evict(keepKey: string): Promise<void> {
    while (this.sessions.size > this.maxSessions) {
      let oldestKey: string | undefined;
      let oldest = Number.POSITIVE_INFINITY;
      for (const [key, pending] of this.sessions) {
        if (key === keepKey) continue;
        const session = await pending;
        if (session.getLastUsed() < oldest) {
          oldest = session.getLastUsed();
          oldestKey = key;
        }
      }
      if (!oldestKey) return;
      this.sessions.delete(oldestKey);
    }
  }
}
