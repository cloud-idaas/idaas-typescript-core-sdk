import { ConfigException } from './errors';
import type { HttpClient } from './http';
import type { HttpConfiguration } from './types';

// Official providers may come from a second installed copy of Core.
export const humanSource = Symbol.for('@cloud-idaas/core-sdk/human-source');

export function requireVerifiedTls(client?: HttpClient, config?: HttpConfiguration): void {
  // Also recognize the transport configuration of previously published Core clients.
  const transport = client && 'config' in client ? client.config : undefined;
  if (
    config?.unsafeIgnoreSslCert ||
    (transport &&
      typeof transport === 'object' &&
      'unsafeIgnoreSslCert' in transport &&
      transport.unsafeIgnoreSslCert)
  ) {
    throw new ConfigException(
      'HUMAN authentication requires verified HTTPS',
      'HumanTlsVerificationRequired',
    );
  }
}
