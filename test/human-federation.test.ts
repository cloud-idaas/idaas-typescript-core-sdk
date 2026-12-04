import assert from 'node:assert/strict';
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { inspect } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import type * as Core from '../src';
import { join } from 'node:path';
import {
  HumanFederatedOidcTokenProvider,
  IDaaSMachineCredentialProvider,
  IDaaSCredentialProviderFactory,
  ClientException,
  ConfigException,
  CredentialException,
  type HttpClient,
  type HttpRequest,
  type IDaaSClientConfig,
  type HumanCredential,
} from '../src';
import { HumanSessionCache } from '../src/human-session-cache';

const quiet = { info() {}, warn() {}, error() {} };
const identity = {
  instanceId: 'instance',
  clientId: 'human-client',
  tokenEndpoint: 'https://login.invalid/token',
  deviceAuthorizationEndpoint: 'https://login.invalid/device',
  scope: 'openid offline_access',
};
const sessionConfig = {
  clientId: identity.clientId,
  tokenEndpoint: identity.tokenEndpoint,
  deviceAuthorizationEndpoint: identity.deviceAuthorizationEndpoint,
  idaasInstanceId: identity.instanceId,
};
function config(): IDaaSClientConfig {
  return {
    idaasInstanceId: 'instance',
    clientId: 'machine-client',
    scope: 'pam|role',
    issuer: 'https://login.invalid',
    tokenEndpoint: identity.tokenEndpoint,
    deviceAuthorizationEndpoint: identity.deviceAuthorizationEndpoint,
    authnConfiguration: {
      identityType: 'HUMAN',
      authnMethod: 'OIDC',
      clientDeployEnvironment: 'COMPUTER',
      humanAuthenticateClientId: 'human-client',
      applicationFederatedCredentialName: 'human-federation',
    },
  };
}
function token(expires = Date.now() / 1000 + 3600): HumanCredential {
  return {
    accessToken: 'synthetic-human',
    tokenType: 'Bearer',
    expiresIn: 3600,
    expiresAt: expires,
    refreshToken: 'synthetic-refresh',
  };
}
function device(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    device_code: 'synthetic-device',
    user_code: 'TEST-CODE',
    verification_uri: 'https://login.invalid/verify',
    expires_in: 600,
    interval: 0.001,
    ...overrides,
  };
}
function transport(
  handler?: (form: URLSearchParams, request: HttpRequest) => { code?: number; body: unknown },
): {
  client: HttpClient;
  requests: HttpRequest[];
} {
  const requests: HttpRequest[] = [];
  return {
    requests,
    client: {
      async send(request) {
        requests.push(request);
        const form = new URLSearchParams(request.body);
        const custom = handler?.(form, request);
        const body = request.url.endsWith('/device')
          ? device()
          : {
              access_token:
                form.get('grant_type') === 'client_credentials'
                  ? 'synthetic-machine'
                  : 'synthetic-human',
              token_type: 'Bearer',
              expires_in: 3600,
              refresh_token: 'synthetic-refresh',
            };
        return {
          statusCode: custom?.code || 200,
          headers: {},
          body: JSON.stringify(custom ? custom.body : body),
        };
      },
    },
  };
}

describe('human federation and private sessions', () => {
  let folder: string;
  let path: string;
  const owned: { close(): void | Promise<void> }[] = [];
  beforeEach(async () => {
    folder = await mkdtemp(join(tmpdir(), 'idaas-human-'));
    path = join(folder, 'session.json');
  });
  afterEach(async () => {
    for (const value of owned.splice(0)) await value.close();
    await rm(folder, { recursive: true, force: true });
  });
  function source(http = transport().client, prompt = () => {}) {
    const value = new HumanFederatedOidcTokenProvider(sessionConfig, {
      httpClient: http,
      cachePath: path,
      userCodeHandler: prompt,
      cache: { logger: quiet },
    });
    owned.push(value);
    return value;
  }

  it('keeps an authorized async prompt open while polling', async () => {
    const { client } = transport((_form, request) => ({
      body: request.url.endsWith('/device')
        ? device({ expires_in: 0.5 })
        : { access_token: 'completed', expires_in: 60, token_type: 'Bearer' },
    }));
    let dismissed = false;
    const provider = new HumanFederatedOidcTokenProvider(sessionConfig, {
      httpClient: client,
      cachePath: path,
      cache: { logger: quiet },
      userCodeHandler: (_prompt, signal) =>
        new Promise<void>((resolve) => {
          signal!.addEventListener(
            'abort',
            () => {
              dismissed = true;
              resolve();
            },
            { once: true },
          );
        }),
    });
    owned.push(provider);
    assert.equal(await provider.getAccessToken(), 'completed');
    assert.equal(dismissed, true);
  });

  it('keeps secret values out of default credential and provider diagnostics', async () => {
    const provider = source();
    const credential = await provider.getCredential();
    assert.ok(credential.refreshToken);
    for (const value of [credential, provider]) {
      for (const representation of [inspect(value), JSON.stringify(value)]) {
        assert.equal(representation.includes(credential.accessToken), false);
        assert.equal(representation.includes(credential.refreshToken), false);
      }
    }
  });

  it('rejects a wrongly typed persisted ID token and omits unknown fields', async () => {
    const store = new HumanSessionCache(identity, path);
    await store.write(token());
    const payload = JSON.parse(await readFile(path, 'utf8'));
    payload.token.idToken = 42;
    await writeFile(path, JSON.stringify(payload));
    assert.equal(await store.read(), undefined);
    payload.token.idToken = 'fixture-id';
    payload.token.unknownField = true;
    await writeFile(path, JSON.stringify(payload));
    const restored = await source().getCredential();
    assert.equal(restored.idToken, 'fixture-id');
    assert.equal('unknownField' in restored, false);
  });

  it('restores a valid near-expiry session without refresh material', async () => {
    await new HumanSessionCache(identity, path).write({
      ...token(Date.now() / 1000 + 90),
      refreshToken: undefined,
    });
    const { client, requests } = transport();
    assert.equal(await source(client).getAccessToken(), 'synthetic-human');
    assert.equal(requests.length, 0);
  });

  for (const mode of ['STRICT', 'LENIENT'] as const) {
    it(`honors ${mode} during a transient cold-start refresh failure`, async () => {
      await new HumanSessionCache(identity, path).write(token(Date.now() / 1000 + 90));
      const { client, requests } = transport(() => ({ code: 503, body: {} }));
      const provider = new HumanFederatedOidcTokenProvider(sessionConfig, {
        httpClient: client,
        cachePath: path,
        cache: { failureMode: mode, logger: quiet },
      });
      owned.push(provider);
      if (mode === 'STRICT') await assert.rejects(provider.getAccessToken(), { statusCode: 503 });
      else assert.equal(await provider.getAccessToken(), 'synthetic-human');
      assert.equal(requests.length, 1);
    });
  }

  it('catches up the persisted generation after a temporary write failure', async () => {
    const store = new HumanSessionCache(identity, path);
    await store.write(token(Date.now() / 1000 - 1));
    let now = Date.now();
    let refreshes = 0;
    const provider = new HumanFederatedOidcTokenProvider(sessionConfig, {
      cachePath: path,
      cache: { clock: () => now, random: () => 0, logger: quiet },
      httpClient: {
        async send() {
          refreshes++;
          await chmod(folder, refreshes === 1 ? 0o755 : 0o700);
          return {
            statusCode: 200,
            headers: {},
            body: JSON.stringify({
              access_token: 'fixture-access',
              refresh_token: 'generation-' + refreshes,
              expires_in: 60,
              token_type: 'Bearer',
            }),
          };
        },
      },
    });
    owned.push(provider);
    assert.equal((await provider.getCredential()).refreshToken, 'generation-1');
    now += 50_000;
    assert.equal((await provider.getCredential()).refreshToken, 'generation-2');
    assert.equal((await store.read())?.token.refreshToken, 'generation-2');
  });

  it('requires secure target transport for an injected human source under CLIENT', () => {
    const target = config();
    target.authnConfiguration.identityType = 'CLIENT';
    const options = { oidcTokenProvider: source() };
    assert.throws(
      () =>
        new IDaaSMachineCredentialProvider(
          { ...target, tokenEndpoint: 'http://example.invalid/token' },
          options,
        ),
      { errorCode: 'InvalidEndpoint' },
    );
    assert.throws(
      () =>
        new IDaaSMachineCredentialProvider(
          { ...target, httpConfiguration: { unsafeIgnoreSslCert: true } },
          options,
        ),
      { errorCode: 'HumanTlsVerificationRequired' },
    );
  });

  it('enforces human TLS across independently loaded copies of Core', () => {
    // npm test builds dist first; src and dist have independent constructor identities.
    const other: typeof Core = require('../dist');
    const borrowed = new other.DefaultHttpClient({ unsafeIgnoreSslCert: true });
    const foreignHuman = new other.HumanFederatedOidcTokenProvider(sessionConfig);
    owned.push(borrowed, foreignHuman);
    assert.throws(
      () => new HumanFederatedOidcTokenProvider(sessionConfig, { httpClient: borrowed }),
      { errorCode: 'HumanTlsVerificationRequired' },
    );
    const target = config();
    target.authnConfiguration.identityType = 'CLIENT';
    target.tokenEndpoint = 'http://example.invalid/token';
    assert.throws(
      () => new IDaaSMachineCredentialProvider(target, { oidcTokenProvider: foreignHuman }),
      { errorCode: 'InvalidEndpoint' },
    );
  });

  for (const refusal of [
    'invalid_client_assertion',
    'invalid_request',
    'authorization_server_disabled',
  ]) {
    it(`discards a warmed human target after ${refusal}`, async () => {
      let now = Date.now();
      let status = 200;
      const { client } = transport(() => ({
        code: status,
        body:
          status === 200
            ? { access_token: 'fixture-machine', token_type: 'Bearer', expires_in: 60 }
            : { error: refusal },
      }));
      const provider = new IDaaSMachineCredentialProvider(config(), {
        oidcTokenProvider: {
          async getOidcToken() {
            return 'fixture-human';
          },
        },
        httpClient: client,
        cache: { clock: () => now, random: () => 0, logger: quiet },
      });
      owned.push(provider);
      assert.equal(await provider.getAccessToken(), 'fixture-machine');
      now += 50_000;
      status = 503;
      assert.equal(await provider.getAccessToken(), 'fixture-machine');
      now += 2_000;
      status = 400;
      await assert.rejects(provider.getAccessToken(), { errorCode: refusal });
      await assert.rejects(provider.getAccessToken(), { errorCode: refusal });
      status = 200;
      assert.equal(await provider.getAccessToken(), 'fixture-machine');
    });
  }

  for (const instance of [undefined, '   ']) {
    it(`keeps a standalone session in memory with a ${instance === undefined ? 'missing' : 'blank'} instance ID`, async () => {
      const { client, requests } = transport();
      const cfg = { ...sessionConfig, idaasInstanceId: instance };
      const opts = {
        cachePath: path,
        httpClient: client,
        userCodeHandler() {},
        cache: { logger: quiet },
      };
      const first = new HumanFederatedOidcTokenProvider(cfg, opts);
      owned.push(first);
      await first.getAccessToken();
      await first.getAccessToken();
      assert.equal(requests.length, 2);
      await assert.rejects(stat(path), { code: 'ENOENT' });
      first.close();
      // Even a pre-existing cache keyed by an empty instance must not restore this session.
      await new HumanSessionCache({ ...identity, instanceId: instance || '' }, path).write(token());
      const next = new HumanFederatedOidcTokenProvider(cfg, opts);
      owned.push(next);
      await next.getAccessToken();
      assert.equal(requests.length, 4);
    });
  }

  it('constructs lazily, coalesces readers and persists a private session', async () => {
    const { client, requests } = transport();
    let prompts = 0;
    const value = source(client, () => {
      prompts++;
    });
    assert.equal(requests.length, 0);
    assert.deepEqual(
      await Promise.all(Array.from({ length: 10 }, () => value.getOidcToken())),
      Array(10).fill('synthetic-human'),
    );
    assert.equal(prompts, 1);
    assert.equal(requests.length, 2);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    const form = new URLSearchParams(requests[0]!.body);
    assert.equal(form.get('client_id'), 'human-client');
    assert.equal(form.get('scope'), 'openid offline_access');
    const snapshot = await value.getCredential();
    snapshot.accessToken = 'mutated';
    assert.equal(await value.getAccessToken(), 'synthetic-human');
    value.close();
    const restarted = source(client);
    assert.equal(await restarted.getAccessToken(), 'synthetic-human');
    assert.equal(requests.length, 2);
  });

  it('handles pending and slow_down with a longer following interval', async function () {
    this.timeout(10000);
    let polls = 0;
    const times: number[] = [];
    const { client } = transport((form, request) => {
      if (request.url.endsWith('/device')) return { body: device() };
      times.push(Date.now());
      polls++;
      if (polls <= 2)
        return { code: 400, body: { error: polls === 1 ? 'authorization_pending' : 'slow_down' } };
      return { body: { access_token: 'synthetic-human', token_type: 'Bearer', expires_in: 3600 } };
    });
    assert.equal(await source(client).getOidcToken(), 'synthetic-human');
    assert.equal(polls, 3);
    assert.ok(times[2]! - times[1]! >= 4900);
  });

  for (const error of ['authorization_pending', 'slow_down']) {
    it(`propagates HTTP 403 with ${error} without polling again`, async () => {
      let polls = 0;
      const { client } = transport((_form, request) => {
        if (request.url.endsWith('/device')) return { body: device() };
        polls++;
        return polls === 1
          ? { code: 403, body: { error } }
          : { code: 400, body: { error: 'access_denied' } };
      });
      await assert.rejects(source(client).getCredential(), { statusCode: 403, errorCode: error });
      assert.equal(polls, 1);
    });
  }

  for (const error of ['access_denied', 'expired_token', 'invalid_client']) {
    it(`stops polling on ${error}`, async () => {
      let polls = 0;
      const { client } = transport((_form, request) => {
        if (request.url.endsWith('/device')) return { body: device() };
        polls++;
        return { code: 400, body: { error } };
      });
      await assert.rejects(
        source(client).getCredential(),
        (e: unknown) => e instanceof ClientException && e.errorCode === error,
      );
      assert.equal(polls, 1);
    });
  }

  for (const fault of [
    { device_code: '' },
    { user_code: 'bad\ncode' },
    { verification_uri: 'http://login.invalid' },
    { verification_uri: 'https://user:password@login.invalid' },
    { expires_in: 0 },
    { expires_in: true },
    { interval: -1 },
    { expires_at: 1 },
    { verification_uri_complete: 'https://login.invalid/verify', verification_uri: {} },
    { verification_uri_complete: 'https://login.invalid/verify', user_code: 123 },
  ]) {
    it(`rejects malformed device fields ${Object.keys(fault).join()}`, async () => {
      const { client, requests } = transport(() => ({ body: device(fault) }));
      let prompts = 0;
      await assert.rejects(
        source(client, () => {
          prompts++;
        }).getCredential(),
        (e: unknown) => e instanceof CredentialException || e instanceof ConfigException,
      );
      assert.equal(prompts, 0);
      assert.equal(requests.length, 1);
    });
  }

  it('prefers the complete verification URI and accepts omitted optional expiry', async () => {
    const complete = 'https://login.invalid/verify?user_code=TEST';
    const { client, requests } = transport((_form, request) => ({
      body: request.url.endsWith('/device')
        ? device({
            verification_uri: undefined,
            verification_uri_complete: complete,
            user_code: undefined,
            expires_in: undefined,
          })
        : { access_token: 'synthetic-human', token_type: 'Bearer', expires_in: 3600 },
    }));
    let shown = false;
    const value = new HumanFederatedOidcTokenProvider(sessionConfig, {
      httpClient: client,
      cachePath: path,
      cache: { logger: quiet },
      userCodeHandler: (prompt) => {
        assert.deepEqual(prompt, { verificationUri: complete, userCode: '' });
        shown = true;
      },
    });
    owned.push(value);
    assert.equal(await value.getOidcToken(), 'synthetic-human');
    assert.equal(shown, true);
    assert.equal(requests.length, 2);
  });

  it('expires before issuing a poll at the device deadline', async () => {
    const { client, requests } = transport(() => ({
      body: device({ expires_in: 0.001, interval: 1 }),
    }));
    await assert.rejects(
      source(client).getCredential(),
      (e: unknown) =>
        e instanceof CredentialException && e.errorCode === 'DeviceAuthorizationTimeout',
    );
    assert.equal(requests.length, 1);
  });

  it('keeps a newer login when an old successful refresh finishes late', async () => {
    const store = new HumanSessionCache(identity, path);
    await store.write(token(Date.now() / 1000 - 1));
    const first = source({
      async send() {
        await store.write({ ...token(), accessToken: 'second-login' });
        return {
          statusCode: 200,
          headers: {},
          body: JSON.stringify({
            access_token: 'first-renewed',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        };
      },
    });
    assert.equal(await first.getOidcToken(), 'first-renewed');
    assert.equal(await source().getOidcToken(), 'second-login');
  });

  it('recovers a same-login successor written after an interaction-required result', async () => {
    const store = new HumanSessionCache(identity, path);
    await store.write(token(Date.now() / 1000 - 1));
    const snapshot = await store.read();
    assert.ok(snapshot);
    let calls = 0;
    const value = new HumanFederatedOidcTokenProvider(sessionConfig, {
      cachePath: path,
      cache: { logger: quiet },
      httpClient: {
        async send(request) {
          if (request.url.endsWith('/device'))
            throw new CredentialException('No UI', 'DeviceAuthorizationInteractionRequired');
          calls++;
          return { statusCode: 400, headers: {}, body: JSON.stringify({ error: 'invalid_grant' }) };
        },
      },
    });
    owned.push(value);
    await assert.rejects(value.getCredential(), {
      errorCode: 'DeviceAuthorizationInteractionRequired',
    });
    await store.write({ ...token(), refreshToken: 'successor' }, snapshot.sessionId);
    assert.equal((await value.getCredential()).refreshToken, 'successor');
    assert.equal(calls, 1);
  });

  it('persists a newer refresh generation despite a peer updating the access token', async () => {
    const store = new HumanSessionCache(identity, path);
    const previous = token(Date.now() / 1000 - 1);
    await store.write(previous);
    const snapshot = await store.read();
    assert.ok(snapshot);
    const value = source({
      async send() {
        await store.write({ ...token(), accessToken: 'peer-access' }, snapshot.sessionId);
        return {
          statusCode: 200,
          headers: {},
          body: JSON.stringify({
            access_token: 'new-access',
            refresh_token: 'next-generation',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        };
      },
    });
    assert.equal((await value.getCredential()).refreshToken, 'next-generation');
    assert.equal((await store.read())?.token.refreshToken, 'next-generation');
  });

  it('requires peer verification for standalone and factory HUMAN configurations', async () => {
    const { client, requests } = transport();
    const httpConfiguration = { unsafeIgnoreSslCert: true };
    assert.throws(
      () =>
        new HumanFederatedOidcTokenProvider(sessionConfig, {
          cachePath: path,
          httpClient: client,
          httpConfiguration,
        }),
      { errorCode: 'HumanTlsVerificationRequired' },
    );
    const factory = new IDaaSCredentialProviderFactory({ httpClient: client });
    owned.push(factory);
    await assert.rejects(factory.init({ ...config(), httpConfiguration }), {
      errorCode: 'HumanTlsVerificationRequired',
    });
    assert.equal(requests.length, 0);
  });

  for (const field of ['interval', 'expires_in', 'expires_at']) {
    it(`rejects explicit null in device response ${field}`, async () => {
      const { client, requests } = transport(() => ({ body: device({ [field]: null }) }));
      let prompts = 0;
      await assert.rejects(
        source(client, () => {
          prompts++;
        }).getCredential(),
        { errorCode: 'InvalidDeviceCodeResponse' },
      );
      assert.equal(requests.length, 1);
      assert.equal(prompts, 0);
    });
  }

  for (const refresh of [undefined, 'synthetic-rotated']) {
    it(`refreshes expired persisted sessions and ${refresh ? 'rotates' : 'preserves'} refresh material`, async () => {
      assert.ok(await new HumanSessionCache(identity, path).write(token(Date.now() / 1000 - 1)));
      const { client, requests } = transport((form) => {
        assert.equal(form.get('grant_type'), 'refresh_token');
        assert.equal(form.get('refresh_token'), 'synthetic-refresh');
        assert.equal(form.get('client_id'), 'human-client');
        return {
          body: {
            access_token: 'synthetic-renewed',
            token_type: 'Bearer',
            expires_in: 3600,
            ...(refresh ? { refresh_token: refresh } : {}),
          },
        };
      });
      const result = await source(client).getCredential();
      assert.equal(result.accessToken, 'synthetic-renewed');
      assert.equal(result.refreshToken, refresh || 'synthetic-refresh');
      assert.equal(requests.length, 1);
    });
  }

  it('refreshes a nearly expired persisted session at startup like Java', async () => {
    await new HumanSessionCache(identity, path).write(token(Date.now() / 1000 + 60));
    const { client, requests } = transport((form) => {
      assert.equal(form.get('grant_type'), 'refresh_token');
      return {
        body: { access_token: 'synthetic-renewed', token_type: 'Bearer', expires_in: 3600 },
      };
    });
    assert.equal(await source(client).getAccessToken(), 'synthetic-renewed');
    assert.equal(requests.length, 1);
  });

  it('waits for an overlapping refresh to persist before starting a new login', async () => {
    const store = new HumanSessionCache(identity, path);
    await store.write(token(Date.now() / 1000 - 1), 'shared-login');
    let notifyRejected!: () => void;
    const rejected = new Promise<void>((resolve) => {
      notifyRejected = resolve;
    });
    let refreshes = 0;
    const deviceFlow = transport();
    const client: HttpClient = {
      async send(request) {
        if (new URLSearchParams(request.body).get('grant_type') !== 'refresh_token')
          return deviceFlow.client.send(request);
        if (++refreshes === 1) {
          await rejected;
          await delay(120);
          return {
            statusCode: 200,
            headers: {},
            body: JSON.stringify({
              access_token: 'peer-access',
              refresh_token: 'peer-refresh',
              expires_in: 3600,
              token_type: 'Bearer',
            }),
          };
        }
        notifyRejected();
        return { statusCode: 400, headers: {}, body: JSON.stringify({ error: 'invalid_grant' }) };
      },
    };
    const result = await Promise.all([
      source(client).getAccessToken(),
      source(client).getAccessToken(),
    ]);
    assert.deepEqual(result, ['peer-access', 'peer-access']);
    assert.equal(refreshes, 2);
    assert.equal(deviceFlow.requests.length, 0);
    assert.equal((await store.read())?.sessionId, 'shared-login');
  });

  it('cancels rotation recovery on close without starting device authorization', async () => {
    await new HumanSessionCache(identity, path).write(token(Date.now() / 1000 - 1));
    const { client, requests } = transport(() => {
      setTimeout(() => provider.close(), 30);
      return { code: 400, body: { error: 'invalid_grant' } };
    });
    const provider = source(client);
    await assert.rejects(provider.getAccessToken(), { errorCode: 'Closed' });
    assert.equal(requests.length, 1);
  });

  for (const nearExpiry of [false, true]) {
    it(`recovers another provider's rotated ${nearExpiry ? 'near-expiry' : 'fresh'} session`, async () => {
      const cache = new HumanSessionCache(identity, path);
      await cache.write(token(Date.now() / 1000 - 1), 'original-session');
      const latest = {
        ...token(Date.now() / 1000 + (nearExpiry ? 1 : 3600)),
        accessToken: 'other-access',
        refreshToken: 'other-refresh',
      };
      const attempted: (string | null)[] = [];
      const client: HttpClient = {
        async send(request) {
          const refresh = new URLSearchParams(request.body).get('refresh_token');
          attempted.push(refresh);
          if (refresh === 'synthetic-refresh') {
            await cache.write(latest, 'original-session');
            return {
              statusCode: 400,
              headers: {},
              body: JSON.stringify({ error: 'invalid_grant' }),
            };
          }
          return {
            statusCode: 200,
            headers: {},
            body: JSON.stringify({
              access_token: 'renewed',
              token_type: 'Bearer',
              expires_in: 3600,
            }),
          };
        },
      };
      assert.equal(await source(client).getAccessToken(), nearExpiry ? 'renewed' : 'other-access');
      assert.deepEqual(
        attempted,
        nearExpiry ? ['synthetic-refresh', 'other-refresh'] : ['synthetic-refresh'],
      );
    });
  }

  it('does not adopt a different login after a refresh is rejected', async () => {
    const cache = new HumanSessionCache(identity, path);
    await cache.write(token(Date.now() / 1000 - 1), 'first-login');
    const { client, requests } = transport();
    let attempts = 0;
    const provider = source({
      async send(request) {
        if (new URLSearchParams(request.body).get('grant_type') === 'refresh_token') {
          attempts++;
          await cache.write({ ...token(), refreshToken: 'second-login-refresh' }, 'second-login');
          return { statusCode: 400, headers: {}, body: JSON.stringify({ error: 'invalid_grant' }) };
        }
        return client.send(request);
      },
    });
    await provider.getAccessToken();
    assert.equal(attempts, 1);
    assert.ok(requests.some((request) => request.url.endsWith('/device')));
  });

  it('requires an explicit prompt for redirected output and still allows warm cache reuse', async () => {
    const descriptor = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY');
    Object.defineProperty(process.stdout, 'isTTY', { configurable: true, value: false });
    try {
      const { client, requests } = transport(() => {
        Object.defineProperty(process.stdout, 'isTTY', { configurable: true, value: false });
        return { body: device() };
      });
      const headless = () => {
        const provider = new HumanFederatedOidcTokenProvider(sessionConfig, {
          httpClient: client,
          cachePath: path,
          cache: { logger: quiet },
        });
        owned.push(provider);
        return provider;
      };
      await assert.rejects(headless().getCredential(), {
        errorCode: 'DeviceAuthorizationInteractionRequired',
      });
      assert.equal(requests.length, 0);
      Object.defineProperty(process.stdout, 'isTTY', { configurable: true, value: true });
      await assert.rejects(headless().getCredential(), {
        errorCode: 'DeviceAuthorizationInteractionRequired',
      });
      assert.equal(requests.length, 1);
      await new HumanSessionCache(identity, path).write(token());
      assert.equal(await headless().getAccessToken(), 'synthetic-human');
      assert.equal(requests.length, 1);
    } finally {
      if (descriptor) Object.defineProperty(process.stdout, 'isTTY', descriptor);
      else Reflect.deleteProperty(process.stdout, 'isTTY');
    }
  });

  it('requires a human source when the machine provider is constructed directly', () => {
    const value = config();
    value.authnConfiguration.oidcTokenFilePath = '/unused';
    const { client, requests } = transport();
    assert.throws(() => new IDaaSMachineCredentialProvider(value, { httpClient: client }), {
      errorCode: 'MissingOidcTokenProvider',
    });
    assert.equal(requests.length, 0);
  });

  it('reauthorizes only on invalid_grant and preserves transient failures', async () => {
    await new HumanSessionCache(identity, path).write(token(Date.now() / 1000 - 1));
    let refreshError = 'server_error';
    const { client, requests } = transport((form, request) => {
      if (form.get('grant_type') === 'refresh_token')
        return { code: 400, body: { error: refreshError } };
      return {
        body: request.url.endsWith('/device')
          ? device()
          : { access_token: 'synthetic-human', token_type: 'Bearer', expires_in: 3600 },
      };
    });
    await assert.rejects(source(client).getCredential(), ClientException);
    assert.equal(requests.length, 1);
    refreshError = 'invalid_grant';
    assert.equal(await source(client).getAccessToken(), 'synthetic-human');
    assert.equal(requests.length, 4);
  });

  for (const dimension of Object.keys(identity)) {
    it(`isolates cached sessions by ${dimension}`, async () => {
      await new HumanSessionCache(identity, path).write(token());
      const other = new HumanSessionCache({ ...identity, [dimension]: 'different' }, path);
      assert.equal(await other.read(), undefined);
    });
  }

  for (const fault of ['mode', 'symlink', 'directory', 'malformed', 'oversize', 'token']) {
    it(`ignores unsafe cache ${fault}`, async () => {
      const cache = new HumanSessionCache(identity, path);
      await cache.write(token());
      if (fault === 'mode') await chmod(path, 0o644);
      if (fault === 'symlink') {
        await rm(path);
        await symlink(join(folder, 'target'), path);
      }
      if (fault === 'directory') {
        await rm(path);
        await mkdir(path);
      }
      if (fault === 'malformed') await writeFile(path, 'not JSON');
      if (fault === 'oversize') await writeFile(path, Buffer.alloc(1048577));
      if (fault === 'token')
        await writeFile(path, JSON.stringify({ identity, token: { ...token(), expiresAt: true } }));
      assert.equal(await cache.read(), undefined);
    });
  }

  it('refuses writes through symlinks and public directories', async () => {
    const target = join(folder, 'target');
    await writeFile(target, 'unchanged');
    await symlink(target, path);
    assert.equal(await new HumanSessionCache(identity, path).write(token()), false);
    assert.equal(await readFile(target, 'utf8'), 'unchanged');
    await rm(path);
    await mkdir(path, { mode: 0o755 });
    assert.equal(
      await new HumanSessionCache(identity, join(path, 'session.json')).write(token()),
      false,
    );
  });

  it('closes a factory before queued initialization can request a device code', async () => {
    const { client, requests } = transport();
    const factory = new IDaaSCredentialProviderFactory({ httpClient: client });
    owned.push(factory);
    const rejected = assert.rejects(
      factory.init(config()),
      (e: unknown) => e instanceof ConfigException && e.errorCode === 'Closed',
    );
    await factory.close();
    await rejected;
    assert.equal(requests.length, 0);
  });

  it('rejects plaintext human endpoints even with a caller-supplied OIDC source', async () => {
    const { client, requests } = transport();
    const factory = new IDaaSCredentialProviderFactory({
      httpClient: client,
      oidcTokenProvider: {
        async getOidcToken() {
          throw new Error('The OIDC source must not run');
        },
      },
    });
    owned.push(factory);
    for (const field of ['tokenEndpoint', 'developerApiEndpoint'] as const) {
      await assert.rejects(
        factory.init({ ...config(), [field]: 'http://login.invalid/endpoint' }),
        (e: unknown) => e instanceof ConfigException && e.errorCode === 'InvalidEndpoint',
      );
    }
    assert.equal(requests.length, 0);
  });

  it('aborts a pending prompt and closes an interactive factory without closing borrowed HTTP', async () => {
    let signal: AbortSignal | undefined;
    let shown!: () => void;
    const prompted = new Promise<void>((resolve) => {
      shown = resolve;
    });
    let borrowedClosed = false;
    const { client } = transport(() => ({ body: device({ interval: 60 }) }));
    const borrowed = {
      ...client,
      close() {
        borrowedClosed = true;
      },
    };
    const factory = new IDaaSCredentialProviderFactory({
      httpClient: borrowed,
      humanSession: {
        cachePath: path,
        userCodeHandler: (_prompt, cancellation) => {
          signal = cancellation;
          shown();
          return new Promise<void>(() => {});
        },
      },
      cache: { logger: quiet },
    });
    owned.push(factory);
    const initializing = factory.init(config());
    const rejected = assert.rejects(
      initializing,
      (e: unknown) => e instanceof CredentialException && e.errorCode === 'Closed',
    );
    await prompted;
    await factory.close();
    await rejected;
    assert.equal(signal?.aborted, true);
    assert.equal(borrowedClosed, false);
  });

  it('bounds an in-flight poll and aborts its transport signal at the device deadline', async () => {
    let pollSignal: AbortSignal | undefined;
    let promptSignal: AbortSignal | undefined;
    const { client, requests } = transport(() => ({ body: device({ expires_in: 0.1 }) }));
    const factory = new IDaaSCredentialProviderFactory({
      httpClient: {
        async send(request) {
          if (request.url.endsWith('/device')) return client.send(request);
          pollSignal = request.signal;
          return new Promise(() => {});
        },
      },
      humanSession: {
        cachePath: path,
        userCodeHandler(_prompt, signal) {
          promptSignal = signal;
        },
      },
      cache: { logger: quiet },
    });
    owned.push(factory);
    await assert.rejects(
      factory.init(config()),
      (e: unknown) =>
        e instanceof CredentialException && e.errorCode === 'DeviceAuthorizationTimeout',
    );
    assert.equal(requests.length, 1);
    assert.equal(pollSignal?.aborted, true);
    assert.equal(promptSignal?.aborted, true);
  });

  it('keeps the UI signal active after a synchronous handler returns until close', async () => {
    let pollStarted!: () => void;
    const polling = new Promise<void>((resolve) => {
      pollStarted = resolve;
    });
    let promptSignal: AbortSignal | undefined;
    const { client } = transport(() => ({ body: device() }));
    const provider = new HumanFederatedOidcTokenProvider(sessionConfig, {
      httpClient: {
        async send(request) {
          if (request.url.endsWith('/device')) return client.send(request);
          pollStarted();
          return new Promise(() => {});
        },
      },
      userCodeHandler(_prompt, signal) {
        promptSignal = signal;
      },
      cachePath: path,
      cache: { logger: quiet },
    });
    owned.push(provider);
    const pending = assert.rejects(provider.getCredential(), { errorCode: 'Closed' });
    await polling;
    assert.equal(promptSignal?.aborted, false);
    provider.close();
    await pending;
    assert.equal(promptSignal?.aborted, true);
  });

  it('uses the human assertion for separate machine scopes and rejects policy failures', async () => {
    let denied = false;
    const { client, requests } = transport((form, request) => {
      if (request.url.endsWith('/device')) return { body: device() };
      if (form.get('grant_type') === 'client_credentials') {
        assert.equal(form.get('client_id'), 'machine-client');
        assert.equal(form.get('client_assertion'), 'synthetic-human');
        assert.equal(form.get('application_federated_credential_name'), 'human-federation');
        return {
          code: denied ? 400 : 200,
          body: denied
            ? { error: 'unauthorized_client' }
            : { access_token: 'synthetic-machine', token_type: 'Bearer', expires_in: 3600 },
        };
      }
      return { body: { access_token: 'synthetic-human', token_type: 'Bearer', expires_in: 3600 } };
    });
    let prompts = 0;
    const factory = new IDaaSCredentialProviderFactory({
      httpClient: client,
      humanSession: {
        cachePath: path,
        userCodeHandler: () => {
          prompts++;
        },
      },
      cache: { logger: quiet },
    });
    owned.push(factory);
    await factory.init(config());
    for (const scope of ['pam|role', 'pam|other', 'pam|role'])
      assert.equal(
        await (await factory.getIDaaSCredentialProvider(scope)).getAccessToken(),
        'synthetic-machine',
      );
    assert.equal(prompts, 1);
    assert.equal(
      requests.filter((r) => new URLSearchParams(r.body).get('grant_type') === 'client_credentials')
        .length,
      2,
    );
    denied = true;
    await assert.rejects(factory.getIDaaSCredentialProvider('pam|denied'), ClientException);
  });

  it('cleans failed initialization and can retry with the persisted human session', async () => {
    let denied = true;
    const { client } = transport((form, request) => {
      if (request.url.endsWith('/device')) return { body: device() };
      return form.get('grant_type') === 'client_credentials' && denied
        ? { code: 400, body: { error: 'unauthorized_client' } }
        : {
            body: { access_token: 'synthetic-credential', token_type: 'Bearer', expires_in: 3600 },
          };
    });
    const factory = new IDaaSCredentialProviderFactory({
      httpClient: client,
      humanSession: { cachePath: path, userCodeHandler() {} },
      cache: { logger: quiet },
    });
    owned.push(factory);
    await assert.rejects(factory.init(config()), ClientException);
    assert.throws(() => factory.getConfig(), ConfigException);
    denied = false;
    await factory.init(config());
    assert.equal(
      (await (await factory.getIDaaSCredentialProvider()).getCredential()).accessToken,
      'synthetic-credential',
    );
  });

  for (const fault of [
    { humanAuthenticateClientId: '' },
    { clientDeployEnvironment: 'KUBERNETES' },
    { applicationFederatedCredentialName: '' },
    { authnMethod: 'CLIENT_SECRET_POST' },
    { identityType: 'UNKNOWN' },
  ]) {
    it(`validates human configuration before I/O ${Object.keys(fault).join()}`, async () => {
      const value = config();
      Object.assign(value.authnConfiguration, fault);
      const { client, requests } = transport();
      const factory = new IDaaSCredentialProviderFactory({ httpClient: client });
      owned.push(factory);
      await assert.rejects(factory.init(value), ConfigException);
      assert.equal(requests.length, 0);
    });
  }
});
