import { MCPServersSchema, TokenExchangeMethodEnum } from 'librechat-data-provider';
import {
  ISSUERD_STEP_UP_SCOPE,
  issuerdCibaEndpoint,
  issuerdApprovalUrl,
  issuerdClientAuthMethod,
  issuerdSubject,
  issuerdReturnTo,
  parseStepUpChallenge,
  validateStepUpGrant,
} from '../issuerd';

const challenge = {
  error: 'step_up_required',
  operation_id: 'operation-1',
  binding_message: 'Delete the synthetic target',
  backchannel_authentication_endpoint:
    'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/auth',
  resource: 'https://idp.example.test/realms/demo/mcp',
  required_scope: ISSUERD_STEP_UP_SCOPE,
  expires_in: 300,
};
const expected = {
  cibaEndpoint: challenge.backchannel_authentication_endpoint,
  resource: challenge.resource,
};

describe('Issuerd step-up adapter', () => {
  it('derives and validates the exact CIBA endpoint and resource', () => {
    expect(
      issuerdCibaEndpoint({
        authorization_url: 'https://idp.example.test/realms/demo/protocol/openid-connect/auth',
      }),
    ).toBe(expected.cibaEndpoint);
    expect(parseStepUpChallenge(challenge, expected)).toEqual({
      operationId: 'operation-1',
      bindingMessage: 'Delete the synthetic target',
      backchannelAuthenticationEndpoint: expected.cibaEndpoint,
      resource: expected.resource,
      expiresIn: 300,
    });
    expect(
      parseStepUpChallenge({ ...challenge, error: 'invalid_token' }, expected),
    ).toBeUndefined();
  });

  it.each([
    ['endpoint', { backchannel_authentication_endpoint: 'https://other.example.test/ciba' }],
    ['resource', { resource: 'https://other.example.test/mcp' }],
    ['scope', { required_scope: 'openid mcp:write' }],
    ['operation id', { operation_id: '' }],
    ['expiry', { expires_in: 301 }],
  ])('rejects a changed %s', (_name, change) => {
    expect(() => parseStepUpChallenge({ ...challenge, ...change }, expected)).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
  });

  it('accepts only single-purpose DPoP grants within two minutes', () => {
    const grant = {
      id: 'id',
      operationId: 'operation-1',
      subject: 'operator',
      arguments: {},
      resource: challenge.resource,
      cibaEndpoint: expected.cibaEndpoint,
      accessToken: 'access',
      tokenType: 'DPoP',
      scope: ISSUERD_STEP_UP_SCOPE,
      expiresIn: 120,
    };
    expect(() => validateStepUpGrant(grant)).not.toThrow();
    expect(() => validateStepUpGrant({ ...grant, tokenType: 'Bearer' })).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
    expect(() => validateStepUpGrant({ ...grant, scope: 'openid mcp:write' })).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
    expect(() => validateStepUpGrant({ ...grant, refreshToken: 'refresh' })).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
    expect(() => validateStepUpGrant({ ...grant, expiresIn: 121 })).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
  });

  it('validates exact return targets and client authentication', () => {
    expect(issuerdReturnTo({ ciba: { return_to: 'https://app.example.test/' } })).toBe(
      'https://app.example.test/',
    );
    expect(() => issuerdReturnTo({ ciba: { return_to: 'javascript:alert(1)' } })).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
    expect(issuerdClientAuthMethod({ client_secret: 'secret' })).toBe('client_secret_basic');
    expect(
      issuerdClientAuthMethod({ token_exchange_method: TokenExchangeMethodEnum.DefaultPost }),
    ).toBe('client_secret_post');
    expect(issuerdClientAuthMethod({})).toBe('none');
  });

  it('resolves CIBA endpoint and return targets from environment', () => {
    process.env.CIBA_TEST_ENDPOINT = expected.cibaEndpoint;
    process.env.CIBA_TEST_RETURN_TO = 'https://app.example.test/';
    const config = MCPServersSchema.parse({
      issuerd: {
        type: 'streamable-http',
        url: 'https://mcp.example.test/mcp',
        oauth: {
          ciba: {
            endpoint: '${CIBA_TEST_ENDPOINT}',
            return_to: '${CIBA_TEST_RETURN_TO}',
          },
        },
      },
    });
    expect(config.issuerd.oauth?.ciba?.endpoint).toBe(expected.cibaEndpoint);
    expect(config.issuerd.oauth?.ciba?.return_to).toBe('https://app.example.test/');
    delete process.env.CIBA_TEST_ENDPOINT;
    delete process.env.CIBA_TEST_RETURN_TO;
  });

  it('binds CIBA to the current OAuth subject instead of a display name', () => {
    const token = `header.${Buffer.from(JSON.stringify({ sub: 'subject-id' })).toString('base64url')}.signature`;
    expect(issuerdSubject(token, 'subject-id')).toBe('subject-id');
    expect(() => issuerdSubject(token, 'other-subject')).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
    expect(() => issuerdSubject('opaque', 'subject-id')).toThrow(
      expect.objectContaining({ code: 'unknown' }),
    );
  });

  it('accepts approval only at the configured Issuerd endpoint', () => {
    const oauth = {
      authorization_url: 'https://idp.example.test/realms/demo/protocol/openid-connect/auth',
    };
    const approval =
      'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval?approval_id=123&iss=https%3A%2F%2Fidp.example.test%2Frealms%2Fdemo';
    expect(issuerdApprovalUrl(oauth, approval)).toBe(approval);
    for (const changed of [
      'javascript:alert(1)',
      'https://other.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval?approval_id=123',
      'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/auth?approval_id=123',
      'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval#fragment',
    ]) {
      expect(() => issuerdApprovalUrl(oauth, changed)).toThrow(
        expect.objectContaining({ code: 'invalid_response' }),
      );
    }
  });

  it('accepts a configured public approval URL with an internal CIBA endpoint', () => {
    const oauth = {
      authorization_url: 'https://idp.example.test/realms/demo/protocol/openid-connect/auth',
      ciba: {
        endpoint: 'http://keycloak:8080/realms/demo/protocol/openid-connect/ext/ciba/auth',
        approvalUrlTemplate:
          'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval?auth_req_id=%7Bauth_req_id%7D',
      },
    };
    const approval =
      'https://idp.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval?auth_req_id=request';
    expect(issuerdApprovalUrl(oauth, approval)).toBe(approval);
    expect(() =>
      issuerdApprovalUrl(
        oauth,
        'https://other.example.test/realms/demo/protocol/openid-connect/ext/ciba/approval?auth_req_id=request',
      ),
    ).toThrow(expect.objectContaining({ code: 'invalid_response' }));
  });
});
