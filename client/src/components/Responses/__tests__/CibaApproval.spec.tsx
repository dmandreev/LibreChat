import type { ReactNode } from 'react';
import '@testing-library/jest-dom/extend-expect';
import { dataService } from 'librechat-data-provider';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import CibaApproval from '../CibaApproval';

jest.mock('librechat-data-provider', () => ({
  dataService: {
    cancelMcpCiba: jest.fn().mockResolvedValue({ success: true, status: 'cancelled' }),
  },
  redactCibaArguments: jest.requireActual('librechat-data-provider').redactCibaArguments,
}));

jest.mock('@librechat/client', () => {
  const React = jest.requireActual('react');
  return {
    Button: ({
      children,
      onClick,
      disabled,
      type,
    }: {
      children?: ReactNode;
      onClick?: () => void;
      disabled?: boolean;
      type?: string;
    }) => React.createElement('button', { type: type ?? 'button', onClick, disabled }, children),
  };
});

jest.mock('~/hooks', () => ({
  useLocalize: () => (key: string) => key,
}));

jest.mock('../useDeadline', () => jest.fn(() => false));
jest.mock('../navigation', () => ({ assignApproval: jest.fn(), rememberCibaReturn: jest.fn() }));

import { assignApproval } from '../navigation';

const operation = {
  id: 'internal-operation',
  serverName: 'issuerd',
  state: 'requires_approval' as const,
  operationId: 'provider-operation',
  tool: 'users_delete',
  subject: 'operator',
  bindingMessage: 'Delete the synthetic target',
  arguments: { id: 'target-id', confirmation: 'DELETE' },
  approvalUrl: 'https://idp.example.test/approve/provider-operation',
  expiresAt: Date.now() + 300000,
};

const prompt = {
  actionId: 'action',
  toolName: 'oauth_issuerd',
  authURL: operation.approvalUrl,
  expiresAt: operation.expiresAt,
  ciba: operation,
};

describe('CibaApproval', () => {
  test('shows the exact operation and continues to approval in the same tab', async () => {
    jest.mocked(assignApproval).mockClear();
    render(<CibaApproval prompt={prompt} />);

    expect(screen.getByText('com_ui_ciba_approval_title')).toBeInTheDocument();
    expect(screen.getByText('users_delete')).toBeInTheDocument();
    expect(screen.getByText('operator')).toBeInTheDocument();
    expect(screen.getByText('issuerd')).toBeInTheDocument();
    expect(screen.getByText(operation.bindingMessage)).toBeInTheDocument();
    expect(screen.getByText(/target-id/)).toBeInTheDocument();
    expect(screen.getByText(/DELETE/)).toBeInTheDocument();

    fireEvent.click(screen.getByText('com_ui_ciba_approve'));
    expect(assignApproval).toHaveBeenCalledWith(operation.approvalUrl);
  });

  test('redacts secret arguments before rendering them', () => {
    render(
      <CibaApproval
        prompt={{
          ...prompt,
          ciba: {
            ...operation,
            arguments: { id: 'target-id', password: 'secret-value', confirmation: 'DELETE' },
          },
        }}
      />,
    );
    expect(screen.queryByText(/secret-value/)).not.toBeInTheDocument();
    expect(screen.getByText(/\[redacted\]/)).toBeInTheDocument();
    expect(screen.getByText(/target-id/)).toBeInTheDocument();
    expect(screen.getByText(/DELETE/)).toBeInTheDocument();
  });

  test('cancels only the exact operation through the owner endpoint', async () => {
    render(<CibaApproval prompt={prompt} />);
    fireEvent.click(screen.getByText('com_ui_ciba_cancel'));

    await waitFor(() =>
      expect(dataService.cancelMcpCiba).toHaveBeenCalledWith({
        serverName: 'issuerd',
        operationId: 'internal-operation',
      }),
    );
    expect(screen.getByText('com_ui_ciba_cancelled')).toBeInTheDocument();
  });

  test.each([
    'approved',
    'executing',
    'denied',
    'expired',
    'completed',
    'unknown',
    'cancelled',
  ] as const)('does not offer approval actions after the operation reached %s', (state) => {
    render(<CibaApproval prompt={{ ...prompt, ciba: { ...operation, state } }} />);
    expect(screen.queryByText('com_ui_ciba_approve')).not.toBeInTheDocument();
    expect(screen.queryByText('com_ui_ciba_cancel')).not.toBeInTheDocument();
  });
});
