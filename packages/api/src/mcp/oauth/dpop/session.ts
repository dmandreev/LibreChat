import { randomUUID } from 'crypto';
import type {
  DpopAlgorithm,
  DpopKeyPair,
  DpopNonceSlot,
  DpopProofOptions,
  DpopPublicJwk,
  DpopSessionIdentity,
} from './types';
import { createDpopProof, dpopJwkThumbprint, generateDpopKeyPair } from './proof';

interface DpopSessionOptions {
  algorithm?: DpopAlgorithm;
}

export class DpopSession {
  public readonly algorithm: DpopAlgorithm;
  public readonly thumbprint: string;
  private readonly keys: DpopKeyPair;
  private readonly nonces = new Map<string, string>();

  private constructor(options: DpopSessionOptions, keys: DpopKeyPair) {
    this.algorithm = options.algorithm ?? 'ES256';
    this.keys = keys;
    this.thumbprint = dpopJwkThumbprint(keys.publicJwk);
  }

  static async create(options: DpopSessionOptions = {}): Promise<DpopSession> {
    return new DpopSession(options, await generateDpopKeyPair());
  }

  getPublicJwk(): DpopPublicJwk {
    return { ...this.keys.publicJwk };
  }

  async createProof(options: DpopProofOptions): Promise<string> {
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

  async getOrCreate(identity: DpopSessionIdentity): Promise<DpopSession> {
    const key = identityKey(identity);
    let session = this.sessions.get(key);
    if (!session) {
      session = DpopSession.create({ algorithm: identity.algorithm });
      this.sessions.set(key, session);
    }
    try {
      return await session;
    } catch (error) {
      if (this.sessions.get(key) === session) {
        this.sessions.delete(key);
      }
      throw error;
    }
  }

  async get(identity: DpopSessionIdentity): Promise<DpopSession | undefined> {
    return this.sessions.get(identityKey(identity));
  }

  delete(identity: DpopSessionIdentity): boolean {
    return this.sessions.delete(identityKey(identity));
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
}
