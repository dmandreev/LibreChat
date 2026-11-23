import { randomUUID } from 'crypto';
import type { CibaOperationRecord, CibaOperationState } from '~/models/cibaOperation';
import { createCibaOperationModel } from '~/models/cibaOperation';
import { createIndexesWithRetry } from '~/utils/retry';
import { decryptV2, encryptV2 } from '~/crypto';

export type { CibaOperationRecord, CibaOperationState } from '~/models/cibaOperation';

export interface CibaOperationScope {
  id: string;
  tenantId?: string;
  userId: string;
  serverName: string;
}

export interface CibaOperationByOperationScope extends Omit<CibaOperationScope, 'id'> {
  operationId: string;
}

export interface CibaOperationCreateInput extends Omit<CibaOperationScope, 'id'> {
  clientId: string;
  tool: string;
  operationId: string;
  subject: string;
  argumentsHash: string;
  requiredScope: string;
  resource: string;
  cibaEndpoint: string;
  tokenEndpoint: string;
  bindingMessage: string;
  expiresAt: Date;
  nextPollAt: Date;
  pollIntervalMs: number;
  payload: Record<string, unknown>;
}

export type CibaCreateResult =
  | { ok: true; value: CibaOperationRecord }
  | { ok: false; error: { code: 'duplicate' | 'secret_payload' } };

interface PollResultOptions {
  intervalMs?: number;
  grantExpiresAt?: Date;
}

interface ExecutionBinding {
  operationId: string;
  subject: string;
  argumentsHash: string;
  resource: string;
  cibaEndpoint: string;
  now: Date;
}

export interface CibaOperationStore {
  create(input: CibaOperationCreateInput): Promise<CibaCreateResult>;
  get(scope: CibaOperationScope, now?: Date): Promise<CibaOperationRecord | null>;
  getByOperation(
    scope: CibaOperationByOperationScope,
    now?: Date,
  ): Promise<CibaOperationRecord | null>;
  readPayload(scope: CibaOperationScope): Promise<Record<string, unknown> | null>;
  claimPoll(
    scope: CibaOperationScope,
    now: Date,
    intervalMs: number,
  ): Promise<CibaOperationRecord | null>;
  setPollResult(
    scope: CibaOperationScope,
    expectedVersion: number,
    result: 'pending' | 'approved' | 'denied' | 'expired' | 'unknown',
    now: Date,
    options?: PollResultOptions,
  ): Promise<CibaOperationRecord | null>;
  claimExecution(
    scope: CibaOperationScope,
    expected: ExecutionBinding,
  ): Promise<CibaOperationRecord | null>;
  finishExecution(
    scope: CibaOperationScope,
    expectedVersion: number,
    result: 'completed' | 'unknown',
    now: Date,
  ): Promise<CibaOperationRecord | null>;
  cancel(scope: CibaOperationScope, now: Date): Promise<CibaOperationRecord | null>;
  recover(scope: CibaOperationScope, now: Date): Promise<CibaOperationRecord | null>;
}

const TERMINAL = new Set<CibaOperationState>([
  'denied',
  'expired',
  'completed',
  'unknown',
  'cancelled',
]);
const ACTIVE = ['requires_approval', 'pending', 'approved', 'executing'];

function scopeFilter(scope: CibaOperationScope | CibaOperationByOperationScope) {
  return {
    ...('id' in scope ? { id: scope.id } : { operationId: scope.operationId }),
    tenantId: scope.tenantId ?? { $exists: false },
    userId: scope.userId,
    serverName: scope.serverName,
  };
}

function assertSafePayload(value: unknown): void {
  if (Array.isArray(value)) {
    value.forEach(assertSafePayload);
    return;
  }
  if (!value || typeof value !== 'object') {
    return;
  }
  for (const [key, nested] of Object.entries(value)) {
    if (['access_token', 'refresh_token', 'id_token', 'private_key', 'dpop_proof'].includes(key)) {
      throw new Error('secret_payload');
    }
    assertSafePayload(nested);
  }
}

export function createCibaOperationStore(mongoose: typeof import('mongoose')): CibaOperationStore {
  const Model = createCibaOperationModel(mongoose);
  let indexPromise: Promise<unknown> | null = null;

  function ensureIndexes(): Promise<unknown> {
    indexPromise ??= createIndexesWithRetry(Model).catch((error: unknown) => {
      indexPromise = null;
      throw error;
    });
    return indexPromise;
  }

  async function read(
    record: CibaOperationRecord | null,
    now = new Date(),
  ): Promise<CibaOperationRecord | null> {
    if (!record || TERMINAL.has(record.state)) {
      return record;
    }
    const expired = await Model.findOneAndUpdate(
      {
        ...scopeFilter(record),
        state: { $in: ACTIVE },
        $or: [{ expiresAt: { $lte: now } }, { grantExpiresAt: { $lte: now } }],
      },
      { $set: { state: 'expired', updatedAt: now }, $inc: { version: 1 } },
      { new: true },
    ).lean();
    return expired ?? record;
  }

  async function create(input: CibaOperationCreateInput): Promise<CibaCreateResult> {
    await ensureIndexes();
    try {
      assertSafePayload(input.payload);
    } catch {
      return { ok: false, error: { code: 'secret_payload' } };
    }
    const payload = await encryptV2(JSON.stringify(input.payload));
    try {
      const record = await Model.create({
        id: randomUUID(),
        ...input,
        payload,
        state: 'requires_approval',
        attempts: 0,
        version: 0,
      });
      const { _id, ...plain } = record.toObject();
      return { ok: true, value: plain as CibaOperationRecord };
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === 11000) {
        return { ok: false, error: { code: 'duplicate' } };
      }
      throw error;
    }
  }

  async function get(scope: CibaOperationScope, now?: Date): Promise<CibaOperationRecord | null> {
    const record = await Model.findOne(scopeFilter(scope)).lean();
    return read(record, now);
  }

  async function getByOperation(
    scope: CibaOperationByOperationScope,
    now?: Date,
  ): Promise<CibaOperationRecord | null> {
    const record = await Model.findOne(scopeFilter(scope)).lean();
    return read(record, now);
  }

  async function readPayload(scope: CibaOperationScope): Promise<Record<string, unknown> | null> {
    const record = await Model.findOne(scopeFilter(scope)).lean();
    if (!record) {
      return null;
    }
    return JSON.parse(await decryptV2(record.payload)) as Record<string, unknown>;
  }

  async function claimPoll(
    scope: CibaOperationScope,
    now: Date,
    intervalMs: number,
  ): Promise<CibaOperationRecord | null> {
    return Model.findOneAndUpdate(
      {
        ...scopeFilter(scope),
        state: { $in: ['requires_approval', 'pending'] },
        nextPollAt: { $lte: now },
        expiresAt: { $gt: now },
      },
      {
        $set: {
          state: 'pending',
          nextPollAt: new Date(now.getTime() + intervalMs),
          updatedAt: now,
        },
        $inc: { attempts: 1, version: 1 },
      },
      { new: true },
    ).lean();
  }

  async function setPollResult(
    scope: CibaOperationScope,
    expectedVersion: number,
    result: 'pending' | 'approved' | 'denied' | 'expired' | 'unknown',
    now: Date,
    options?: PollResultOptions,
  ): Promise<CibaOperationRecord | null> {
    const state = result === 'pending' ? 'pending' : result;
    return Model.findOneAndUpdate(
      { ...scopeFilter(scope), state: 'pending', version: expectedVersion },
      {
        $set: {
          state,
          nextPollAt: now,
          updatedAt: now,
          ...(result === 'pending' && {
            nextPollAt: new Date(now.getTime() + options!.intervalMs!),
            pollIntervalMs: options!.intervalMs!,
          }),
          ...(result === 'approved' && { grantExpiresAt: options!.grantExpiresAt! }),
        },
        $inc: { version: 1 },
      },
      { new: true },
    ).lean();
  }

  async function claimExecution(
    scope: CibaOperationScope,
    expected: ExecutionBinding,
  ): Promise<CibaOperationRecord | null> {
    const { now, ...binding } = expected;
    return Model.findOneAndUpdate(
      {
        ...scopeFilter(scope),
        ...binding,
        state: 'approved',
        grantExpiresAt: { $gt: now },
      },
      { $set: { state: 'executing', updatedAt: now }, $inc: { version: 1 } },
      { new: true },
    ).lean();
  }

  async function finishExecution(
    scope: CibaOperationScope,
    expectedVersion: number,
    result: 'completed' | 'unknown',
    now: Date,
  ): Promise<CibaOperationRecord | null> {
    return Model.findOneAndUpdate(
      { ...scopeFilter(scope), state: 'executing', version: expectedVersion },
      { $set: { state: result, updatedAt: now }, $inc: { version: 1 } },
      { new: true },
    ).lean();
  }

  async function cancel(scope: CibaOperationScope, now: Date): Promise<CibaOperationRecord | null> {
    return Model.findOneAndUpdate(
      { ...scopeFilter(scope), state: { $in: ['requires_approval', 'pending'] } },
      { $set: { state: 'cancelled', updatedAt: now }, $inc: { version: 1 } },
      { new: true },
    ).lean();
  }

  async function recover(
    scope: CibaOperationScope,
    now: Date,
  ): Promise<CibaOperationRecord | null> {
    return Model.findOneAndUpdate(
      { ...scopeFilter(scope), state: { $in: ['approved', 'executing'] } },
      { $set: { state: 'unknown', updatedAt: now }, $inc: { version: 1 } },
      { new: true },
    ).lean();
  }

  return {
    create,
    get,
    getByOperation,
    readPayload,
    claimPoll,
    setPollResult,
    claimExecution,
    finishExecution,
    cancel,
    recover,
  };
}
