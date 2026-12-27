import { describe, expect, it } from 'vitest';
import { localizeError } from '../../../packages/shared/src/i18n';

describe('client version errors', () => {
  it('handles a server message wrapped by the desktop RPC layer', () => {
    const error = new Error('Error invoking remote method: Please update your app to continue using Bitwarden');
    expect(localizeError(error, 'zh-CN')).toContain('更新的客户端');
    expect(localizeError(error, 'en')).toContain('newer client');
  });

  it('recognizes the machine code without displaying the response body', () => {
    const message = localizeError('HTTP 400: {"error":"invalid_client_version","message":"server details"}', 'en');
    expect(message).toContain('web vault');
    expect(message).not.toContain('server details');
    expect(localizeError('Username or password is incorrect', 'en')).not.toContain('newer client');
  });
});
