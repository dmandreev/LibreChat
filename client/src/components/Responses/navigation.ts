import { Constants } from 'librechat-data-provider';

const RETURN_KEY = 'mcp_ciba_return_conversation';
const CONVERSATION_ID = /^[A-Za-z0-9_-]{1,128}$/;

function validConversation(value: string | null): value is string {
  return value != null && value !== Constants.NEW_CONVO && CONVERSATION_ID.test(value);
}

export function rememberCibaReturn(clearIfMissing = true): void {
  const match = window.location.pathname.match(/\/c\/([^/]+)\/?$/);
  let conversation: string | null = null;
  if (match) {
    try {
      const candidate = decodeURIComponent(match[1]);
      if (validConversation(candidate)) conversation = candidate;
    } catch {
      conversation = null;
    }
  }
  try {
    if (conversation) {
      window.sessionStorage.setItem(RETURN_KEY, conversation);
    } else if (clearIfMissing) {
      window.sessionStorage.removeItem(RETURN_KEY);
    }
  } catch {
    // A blocked store only loses the convenience of returning to the conversation.
  }
}

export function readCibaReturn(): string | null {
  try {
    const conversation = window.sessionStorage.getItem(RETURN_KEY);
    return validConversation(conversation) ? conversation : null;
  } catch {
    return null;
  }
}

export function clearCibaReturn(): void {
  try {
    window.sessionStorage.removeItem(RETURN_KEY);
  } catch {
    // A blocked store has no durable state to clear.
  }
}

export function assignApproval(url: string): void {
  rememberCibaReturn(false);
  window.location.assign(url);
}
