export interface CibaApprovalView {
  id: string;
  serverName: string;
  state:
    | 'requires_approval'
    | 'pending'
    | 'approved'
    | 'executing'
    | 'denied'
    | 'expired'
    | 'completed'
    | 'unknown'
    | 'cancelled';
  operationId: string;
  tool: string;
  subject: string;
  bindingMessage: string;
  arguments: unknown;
  approvalUrl?: string;
  expiresAt: number;
}
