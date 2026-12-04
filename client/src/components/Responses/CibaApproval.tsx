import { useEffect, useState } from 'react';
import { Button } from '@librechat/client';
import { dataService, redactCibaArguments } from 'librechat-data-provider';
import type { ResponseReviewView } from 'librechat-data-provider';
import { assignApproval, rememberCibaReturn } from './navigation';
import useDeadline from './useDeadline';
import { useLocalize } from '~/hooks';

export default function CibaApproval({ prompt }: { prompt: ResponseReviewView['oauth'][number] }) {
  const localize = useLocalize();
  const [cancelled, setCancelled] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [failed, setFailed] = useState(false);
  const operation = prompt.ciba!;
  const expired = useDeadline(prompt.expiresAt);
  useEffect(() => {
    rememberCibaReturn(false);
  }, []);
  const pending = operation.state === 'requires_approval' || operation.state === 'pending';
  const enabled = pending && !cancelled && !cancelling && !expired;

  const cancel = async () => {
    if (!enabled) return;
    setCancelling(true);
    setFailed(false);
    try {
      await dataService.cancelMcpCiba({
        serverName: operation.serverName,
        operationId: operation.id,
      });
      setCancelled(true);
    } catch {
      setFailed(true);
    } finally {
      setCancelling(false);
    }
  };

  if (cancelled) {
    return <p role="status">{localize('com_ui_ciba_cancelled')}</p>;
  }
  if (!pending) {
    return null;
  }

  return (
    <section aria-label={localize('com_ui_ciba_approval_title')} className="space-y-3">
      <h3 className="text-sm font-medium">{localize('com_ui_ciba_approval_title')}</h3>
      <p className="text-text-secondary text-sm">{localize('com_ui_ciba_approval_description')}</p>
      <p className="text-sm">{operation.bindingMessage}</p>
      <dl className="space-y-1 text-sm">
        <div>
          <dt className="inline font-medium">{localize('com_ui_ciba_server')}: </dt>
          <dd className="inline">{operation.serverName}</dd>
        </div>
        <div>
          <dt className="inline font-medium">{localize('com_ui_ciba_tool')}: </dt>
          <dd className="inline">{operation.tool}</dd>
        </div>
        <div>
          <dt className="inline font-medium">{localize('com_ui_ciba_subject')}: </dt>
          <dd className="inline">{operation.subject}</dd>
        </div>
        <div>
          <dt className="inline font-medium">{localize('com_ui_ciba_expires')}: </dt>
          <dd className="inline">{new Date(operation.expiresAt).toISOString()}</dd>
        </div>
      </dl>
      <div>
        <h4 className="text-sm font-medium">{localize('com_ui_ciba_arguments')}</h4>
        <pre className="bg-surface-secondary overflow-auto rounded-lg p-3 text-sm break-words whitespace-pre-wrap">
          {JSON.stringify(redactCibaArguments(operation.arguments), null, 2)}
        </pre>
      </div>
      {failed && <p role="alert">{localize('com_ui_ciba_error')}</p>}
      <div className="flex flex-wrap gap-2">
        {operation.approvalUrl && (
          <Button
            type="button"
            variant="submit"
            disabled={!enabled}
            onClick={() => assignApproval(operation.approvalUrl!)}
          >
            {localize('com_ui_ciba_approve')}
          </Button>
        )}
        <Button type="button" variant="outline" disabled={!enabled} onClick={() => void cancel()}>
          {localize(cancelling ? 'com_ui_submitting' : 'com_ui_ciba_cancel')}
        </Button>
      </div>
    </section>
  );
}
