import { Schema } from 'mongoose';
import type { Model } from 'mongoose';
import { applyTenantIsolation } from './plugins/tenantIsolation';

export type CibaOperationState =
  | 'requires_approval'
  | 'pending'
  | 'approved'
  | 'executing'
  | 'denied'
  | 'expired'
  | 'completed'
  | 'unknown'
  | 'cancelled';

export interface CibaOperationRecord {
  id: string;
  tenantId?: string;
  userId: string;
  serverName: string;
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
  state: CibaOperationState;
  expiresAt: Date;
  grantExpiresAt?: Date;
  nextPollAt: Date;
  pollIntervalMs: number;
  attempts: number;
  version: number;
  payload: string;
  createdAt: Date;
  updatedAt: Date;
}

export function createCibaOperationModel(
  mongoose: typeof import('mongoose'),
): Model<CibaOperationRecord> {
  const schema = new Schema<CibaOperationRecord>(
    {
      id: { type: String, required: true, unique: true },
      tenantId: { type: String, index: true },
      userId: { type: String, required: true },
      serverName: { type: String, required: true },
      clientId: { type: String, required: true },
      tool: { type: String, required: true },
      operationId: { type: String, required: true },
      subject: { type: String, required: true },
      argumentsHash: { type: String, required: true },
      requiredScope: { type: String, required: true },
      resource: { type: String, required: true },
      cibaEndpoint: { type: String, required: true },
      tokenEndpoint: { type: String, required: true },
      bindingMessage: { type: String, required: true },
      state: {
        type: String,
        required: true,
        enum: [
          'requires_approval',
          'pending',
          'approved',
          'executing',
          'denied',
          'expired',
          'completed',
          'unknown',
          'cancelled',
        ],
      },
      expiresAt: { type: Date, required: true },
      grantExpiresAt: Date,
      nextPollAt: { type: Date, required: true },
      pollIntervalMs: { type: Number, required: true, min: 1000 },
      attempts: { type: Number, required: true, default: 0, min: 0 },
      version: { type: Number, required: true, default: 0, min: 0 },
      payload: { type: String, required: true },
    },
    { timestamps: true, minimize: false, read: 'primary' },
  );
  schema.index({ tenantId: 1, userId: 1, serverName: 1, operationId: 1 }, { unique: true });
  schema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  schema.index({ state: 1, nextPollAt: 1 });
  applyTenantIsolation(schema);
  return (
    mongoose.models.CibaOperation ??
    mongoose.model<CibaOperationRecord>('CibaOperation', schema, 'cibaOperations')
  );
}
