import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { clearCibaReturn, readCibaReturn, rememberCibaReturn } from '../navigation';
import CibaReturn from '../CibaReturn';

function setup(strict = false) {
  const router = createMemoryRouter(
    [
      { path: '/', element: <CibaReturn /> },
      {
        path: '/c/:conversationId',
        element: <div data-testid="conversation" />,
      },
    ],
    { initialEntries: ['/'] },
  );
  render(
    strict ? (
      <React.StrictMode>
        <RouterProvider router={router} />
      </React.StrictMode>
    ) : (
      <RouterProvider router={router} />
    ),
  );
  return router;
}

beforeEach(() => {
  clearCibaReturn();
  window.history.replaceState({}, '', '/');
});

afterEach(() => {
  clearCibaReturn();
  window.history.replaceState({}, '', '/');
});

test('remembers only an existing conversation without its query string', () => {
  window.history.replaceState({}, '', '/c/chat-a?code=not-stored');
  rememberCibaReturn();
  expect(readCibaReturn()).toBe('chat-a');

  window.history.replaceState({}, '', '/c/new');
  rememberCibaReturn();
  expect(readCibaReturn()).toBeNull();
});

test('preserves the saved conversation when the route changes before approval', () => {
  window.history.replaceState({}, '', '/c/chat-a');
  rememberCibaReturn(false);
  window.history.replaceState({}, '', '/c/new');
  rememberCibaReturn(false);
  expect(readCibaReturn()).toBe('chat-a');
});

test('restores the exact conversation once after same-tab approval', async () => {
  window.history.replaceState({}, '', '/c/chat-a');
  rememberCibaReturn();
  const router = setup(true);

  await screen.findByTestId('conversation');
  expect(router.state.location.pathname).toBe('/c/chat-a');
  expect(readCibaReturn()).toBeNull();
});

test('keeps the ordinary new-chat destination without a saved approval', async () => {
  const router = setup();
  await waitFor(() => expect(router.state.location.pathname).toBe('/c/new'));
  expect(readCibaReturn()).toBeNull();
});

test('rejects a stored value that is not a conversation id', async () => {
  window.sessionStorage.setItem('mcp_ciba_return_conversation', 'https://evil.example');
  const router = setup();
  await waitFor(() => expect(router.state.location.pathname).toBe('/c/new'));
  expect(readCibaReturn()).toBeNull();
});
