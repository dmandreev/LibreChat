import { decryptV2 } from '@librechat/data-schemas';
import type { CibaOperationScope, CibaOperationStore } from '@librechat/data-schemas';
import type {
  CibaApprovedOperation,
  CibaOperation,
  CibaOperationView,
  CibaServiceResult,
  CibaStartOperation,
} from './types';
import type { CibaClient } from './client';
import { hashArguments } from './canonical';
import { CibaError } from './errors';

interface StoredPayload {
  authReqId: string;
  approvalUrl?: string;
  arguments: unknown;
  subject: string;
  loginHint: string;
  maxGrantSeconds: number;
}

interface CibaServiceOptions {
  store: CibaOperationStore;
  client: CibaClient;
  now?: () => number;
}

export class CibaService {
  private readonly store: CibaOperationStore;
  private readonly client: CibaClient;
  private readonly now: () => number;
  private readonly grants = new Map<string, CibaApprovedOperation>();

  constructor(options: CibaServiceOptions) {
    this.store = options.store;
    this.client = options.client;
    this.now = options.now ?? Date.now;
  }

  async start(input: CibaStartOperation): Promise<CibaServiceResult> {
    const argumentsHash = hashArguments(input.arguments);
    const scope = {
      tenantId: input.tenantId,
      userId: input.userId,
      serverName: input.serverName,
      operationId: input.operationId,
    };
    const existing = await this.store.getByOperation(scope, new Date(this.now()));
    if (existing) {
      if (existing.argumentsHash !== argumentsHash) {
        return { status: 'conflict', operation: await this.view(existing) };
      }
      return this.existing(existing);
    }
    let initiated;
    try {
      initiated = await this.client.start(input);
    } catch (error) {
      if (error instanceof CibaError && error.code === 'cancelled') {
        throw error;
      }
      if (
        error instanceof CibaError &&
        (error.code === 'unavailable' || error.code === 'timeout')
      ) {
        return { status: 'unavailable' };
      }
      return { status: 'unknown' };
    }
    const created = await this.store.create({
      ...scope,
      clientId: this.client.id,
      tool: input.tool,
      subject: input.subject,
      argumentsHash,
      requiredScope: input.scope,
      resource: input.resource,
      cibaEndpoint: input.cibaEndpoint,
      tokenEndpoint: input.tokenEndpoint,
      bindingMessage: input.bindingMessage,
      expiresAt: new Date(
        this.now() + Math.min(initiated.expiresIn * 1000, input.approvalTimeoutMs ?? 300_000),
      ),
      nextPollAt: new Date(this.now()),
      pollIntervalMs: initiated.intervalMs,
      payload: {
        authReqId: initiated.authReqId,
        approvalUrl: initiated.approvalUrl,
        arguments: input.arguments,
        subject: input.subject,
        loginHint: input.loginHint,
        maxGrantSeconds: input.maxGrantSeconds ?? 120,
      },
    });
    if (!created.ok) {
      const current = await this.store.getByOperation(scope, new Date(this.now()));
      if (created.error.code === 'duplicate' && current?.argumentsHash === argumentsHash) {
        return this.existing(current);
      }
      return { status: 'conflict', operation: current ? await this.view(current) : undefined };
    }
    return { status: 'requires_approval', operation: await this.view(created.value) };
  }

  async get(scope: CibaOperationScope): Promise<CibaServiceResult> {
    const operation = await this.store.get(scope, new Date(this.now()));
    if (!operation) {
      return { status: 'not_found' };
    }
    return this.existing(operation);
  }

  async poll(scope: CibaOperationScope): Promise<CibaServiceResult> {
    const operation = await this.store.get(scope, new Date(this.now()));
    if (!operation) {
      return { status: 'not_found' };
    }
    if (
      ['denied', 'expired', 'completed', 'unknown', 'cancelled', 'approved', 'executing'].includes(
        operation.state,
      )
    ) {
      return this.existing(operation);
    }
    const claimed = await this.store.claimPoll(
      scope,
      new Date(this.now()),
      operation.pollIntervalMs,
    );
    if (!claimed) {
      return { status: 'pending', operation: await this.view(operation) };
    }
    const payload = await this.payload(claimed);
    const result = await this.client.poll({
      tokenEndpoint: claimed.tokenEndpoint,
      authReqId: payload.authReqId,
      resource: claimed.resource,
      scope: claimed.requiredScope,
      intervalMs: claimed.pollIntervalMs,
    });
    if (result.kind === 'unavailable') {
      return { status: 'unavailable', operation: await this.view(claimed) };
    }
    if (result.kind === 'pending') {
      const pending = await this.store.setPollResult(
        scope,
        claimed.version,
        'pending',
        new Date(this.now()),
        {
          intervalMs: result.intervalMs,
        },
      );
      return { status: 'pending', operation: await this.view(pending ?? claimed) };
    }
    if (result.kind === 'approved') {
      const maxGrantSeconds = Math.min(result.grant.expiresIn, payload.maxGrantSeconds);
      const approved = await this.store.setPollResult(
        scope,
        claimed.version,
        'approved',
        new Date(this.now()),
        {
          grantExpiresAt: new Date(this.now() + maxGrantSeconds * 1000),
        },
      );
      if (!approved) {
        return { status: 'replay', operation: await this.view(claimed) };
      }
      const grant: CibaApprovedOperation = {
        ...result.grant,
        expiresIn: maxGrantSeconds,
        id: approved.id,
        operationId: approved.operationId,
        subject: approved.subject,
        arguments: payload.arguments,
        resource: approved.resource,
        cibaEndpoint: approved.cibaEndpoint,
      };
      this.grants.set(approved.id, grant);
      return { status: 'approved', operation: await this.view(approved), grant };
    }
    let state: 'denied' | 'expired' | 'unknown' = 'unknown';
    if (result.kind === 'denied') {
      state = 'denied';
    } else if (result.kind === 'expired') {
      state = 'expired';
    }
    const terminal = await this.store.setPollResult(
      scope,
      claimed.version,
      state,
      new Date(this.now()),
    );
    return { status: this.status(state), operation: await this.view(terminal ?? claimed) };
  }

  async execute(
    scope: CibaOperationScope,
    grant: CibaApprovedOperation,
    run: (accessToken: string) => Promise<unknown>,
    signal?: AbortSignal,
  ): Promise<CibaServiceResult> {
    const authorized = this.grants.get(scope.id);
    if (
      !authorized ||
      authorized.accessToken !== grant.accessToken ||
      authorized.operationId !== grant.operationId ||
      authorized.subject !== grant.subject ||
      authorized.resource !== grant.resource ||
      authorized.cibaEndpoint !== grant.cibaEndpoint ||
      hashArguments(authorized.arguments) !== hashArguments(grant.arguments)
    ) {
      return { status: 'replay' };
    }
    const claimed = await this.store.claimExecution(scope, {
      operationId: grant.operationId,
      subject: grant.subject,
      argumentsHash: hashArguments(grant.arguments),
      resource: grant.resource,
      cibaEndpoint: grant.cibaEndpoint,
      now: new Date(this.now()),
    });
    if (!claimed) {
      return { status: 'replay' };
    }
    try {
      const result = await run(grant.accessToken);
      const completed = await this.store.finishExecution(
        scope,
        claimed.version,
        'completed',
        new Date(this.now()),
      );
      if (!completed) {
        const current = await this.store.get(scope, new Date(this.now()));
        this.grants.delete(scope.id);
        return current
          ? this.existing(current)
          : { status: 'unknown', operation: await this.view(claimed) };
      }
      this.grants.delete(scope.id);
      return { status: 'completed', operation: await this.view(completed), result };
    } catch (error) {
      if (signal?.aborted || (error instanceof CibaError && error.code === 'cancelled')) {
        const cancelled = await this.store.cancel(scope, new Date(this.now()));
        this.grants.delete(scope.id);
        return { status: 'cancelled', operation: await this.view(cancelled ?? claimed) };
      }
      const unknown = await this.store.finishExecution(
        scope,
        claimed.version,
        'unknown',
        new Date(this.now()),
      );
      this.grants.delete(scope.id);
      return { status: 'unknown', operation: await this.view(unknown ?? claimed) };
    }
  }

  async cancel(scope: CibaOperationScope): Promise<CibaServiceResult> {
    const cancelled = await this.store.cancel(scope, new Date(this.now()));
    this.grants.delete(scope.id);
    if (!cancelled) {
      return { status: 'not_found' };
    }
    return { status: 'cancelled', operation: await this.view(cancelled) };
  }

  async recover(scope: CibaOperationScope): Promise<CibaServiceResult> {
    const recovered = await this.store.recover(scope, new Date(this.now()));
    this.grants.delete(scope.id);
    if (!recovered) {
      return { status: 'not_found' };
    }
    return { status: 'unknown', operation: await this.view(recovered) };
  }

  private async existing(operation: CibaOperation): Promise<CibaServiceResult> {
    const view = await this.view(operation);
    if (operation.state === 'completed') {
      return { status: 'completed', operation: view, result: undefined };
    }
    if (operation.state === 'approved') {
      const grant = this.grants.get(operation.id);
      return grant
        ? { status: 'approved', operation: view, grant }
        : { status: 'unknown', operation: view };
    }
    if (operation.state === 'executing') {
      return { status: 'unknown', operation: view };
    }
    return { status: this.status(operation.state), operation: view };
  }

  private async payload(operation: CibaOperation): Promise<StoredPayload> {
    const payload = JSON.parse(await decryptV2(operation.payload)) as Partial<StoredPayload>;
    if (
      typeof payload.authReqId !== 'string' ||
      typeof payload.subject !== 'string' ||
      typeof payload.loginHint !== 'string' ||
      typeof payload.maxGrantSeconds !== 'number'
    ) {
      throw new CibaError('invalid_response', 'Stored CIBA payload is invalid');
    }
    return payload as StoredPayload;
  }

  private async view(operation: CibaOperation): Promise<CibaOperationView> {
    const payload = await this.payload(operation);
    return {
      id: operation.id,
      serverName: operation.serverName,
      state: operation.state,
      operationId: operation.operationId,
      tool: operation.tool,
      subject: operation.subject,
      bindingMessage: operation.bindingMessage,
      arguments: payload.arguments,
      ...(payload.approvalUrl && { approvalUrl: payload.approvalUrl }),
      pollIntervalMs: operation.pollIntervalMs,
      expiresAt: operation.expiresAt,
    };
  }

  private status(
    state: CibaOperation['state'],
  ): Exclude<CibaOperation['state'], 'approved' | 'executing' | 'completed'> {
    return state as Exclude<CibaOperation['state'], 'approved' | 'executing' | 'completed'>;
  }
}
