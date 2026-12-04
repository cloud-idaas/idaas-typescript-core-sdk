import { setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { randomUUID } from 'node:crypto';
import { inspect } from 'node:util';
import { humanSource, requireVerifiedTls } from './human-transport';
import { CachedResultSupplier, type CacheOptions } from './cache';
import { endpointUrl, record, required } from './config';
import { parseTokenResponse } from './credential-provider';
import {
  ClientException,
  ConfigException,
  CredentialException,
  HttpException,
  ServerException,
} from './errors';
import { DefaultHttpClient, parseJson, type HttpClient } from './http';
import { HumanSessionCache } from './human-session-cache';
import type {
  HttpConfiguration,
  IDaaSCredential,
  IDaaSCredentialProvider,
  OidcTokenProvider,
} from './types';

const deviceWaitLimitMs = 180_000;
const rotationWaitLimitMs = 1_500;

function interactiveOutput(): NodeJS.WriteStream {
  const output = process.stdout;
  if (!output.isTTY)
    throw new CredentialException(
      'Device authorization requires an interactive terminal or a userCodeHandler',
      'DeviceAuthorizationInteractionRequired',
    );
  return output;
}

/** Human access credentials; refresh material is never included in SDK diagnostics. */
export interface HumanCredential extends IDaaSCredential {
  refreshToken?: string;
  idToken?: string;
}
/** Public device prompt, deliberately excluding device_code and token material. */
export interface DeviceAuthorizationPrompt {
  verificationUri: string;
  userCode: string;
}
export interface HumanSessionConfiguration {
  clientId: string;
  tokenEndpoint: string;
  deviceAuthorizationEndpoint: string;
  /** Required to persist or restore the session on disk. */
  idaasInstanceId?: string;
}
export interface HumanProviderOptions {
  httpClient?: HttpClient;
  httpConfiguration?: HttpConfiguration;
  cache?: CacheOptions;
  /** Explicit private POSIX cache file; otherwise the environment/default private path is used. */
  cachePath?: string;
  /** Displays the prompt. The signal remains active through polling and aborts when authorization ends. */
  userCodeHandler?: (
    prompt: Readonly<DeviceAuthorizationPrompt>,
    signal?: AbortSignal,
  ) => void | Promise<void>;
}

/** Lazy device-flow session with coalesced acquisition, private persistence and refresh-token rotation. */
export class HumanFederatedOidcTokenProvider implements IDaaSCredentialProvider, OidcTokenProvider {
  private readonly http: HttpClient;
  private readonly cache: CachedResultSupplier<HumanCredential>;
  private readonly session?: HumanSessionCache;
  private readonly stopped = new AbortController();
  private last?: HumanCredential;
  private persisted?: HumanCredential;
  private sessionId?: string;
  private rejectedRefresh?: string;
  private loaded = false;

  /**
   * @param config - Public human client and HTTPS token/device endpoints, independent of target M2M scope.
   * @param options - Caller-owned HTTP/observers and an optional private session file.
   * @remarks Construction performs no network or cache I/O. Private disk reuse requires POSIX ownership/modes.
   */
  constructor(
    private readonly config: HumanSessionConfiguration,
    private readonly options: HumanProviderOptions = {},
  ) {
    record(config, 'configuration');
    this.config = { ...config };
    this.options = { ...options };
    required(config.clientId, 'humanAuthenticateClientId');
    for (const endpoint of [config.tokenEndpoint, config.deviceAuthorizationEndpoint]) {
      required(endpoint, 'human authentication endpoint');
      if (!endpoint.includes('://') || endpointUrl(endpoint).protocol !== 'https:')
        throw new ConfigException(
          'Human authentication endpoints require HTTPS',
          'InvalidEndpoint',
        );
    }
    if (options.userCodeHandler !== undefined && typeof options.userCodeHandler !== 'function')
      throw new ConfigException('Device prompt must be a function', 'InvalidConfiguration');
    Object.defineProperties(this, {
      [humanSource]: { value: true },
      [inspect.custom]: { value: () => '[HumanFederatedOidcTokenProvider]' },
      toJSON: { value: () => '[HumanFederatedOidcTokenProvider]' },
    });
    requireVerifiedTls(options.httpClient, options.httpConfiguration);
    this.http = options.httpClient || new DefaultHttpClient(options.httpConfiguration);
    if (typeof config.idaasInstanceId === 'string' && config.idaasInstanceId.trim()) {
      this.session = new HumanSessionCache(
        {
          instanceId: config.idaasInstanceId,
          clientId: config.clientId,
          tokenEndpoint: config.tokenEndpoint,
          deviceAuthorizationEndpoint: config.deviceAuthorizationEndpoint,
          scope: 'openid offline_access',
        },
        options.cachePath,
      );
    }
    this.cache = new CachedResultSupplier(async () => {
      const token = await this.acquire();
      this.ensureOpen();
      // A disk snapshot may already have been rotated again by another process.
      const fromCache = token === this.last;
      const saved =
        fromCache ||
        (await this.session?.write(
          token,
          this.sessionId,
          this.last ? (this.persisted ?? null) : undefined,
        ));
      this.ensureOpen();
      if (saved && !fromCache) this.persisted = token;
      this.last = token;
      if (this.session && !saved) {
        try {
          this.options.cache?.logger?.warn('human_cache_write_failed', { status: 'memory_only' });
        } catch {
          /* Logging must not alter session validity. */
        }
      }
      return { value: token, expiresAt: token.expiresAt * 1000, ttlMs: token.expiresIn * 1000 };
    }, options.cache);
  }

  /** @returns An independent unexpired human session snapshot; rejects after close. */
  async getCredential(): Promise<HumanCredential> {
    this.ensureOpen();
    const value = await this.cache.get();
    this.ensureOpen();
    if (value.expiresAt * 1000 <= Date.now())
      throw new CredentialException('Human session has expired', 'ExpiredHumanCredential');
    return Object.defineProperties(
      { ...value },
      {
        [inspect.custom]: { value: () => '[HumanCredential redacted]' },
        toJSON: { value: () => '[HumanCredential redacted]' },
      },
    );
  }
  /** @returns The access token sharing the human session's cache. */
  async getAccessToken(): Promise<string> {
    return (await this.getCredential()).accessToken;
  }
  /** @returns The human Access Token for OIDC client authentication of the target M2M application. */
  getOidcToken(): Promise<string> {
    return this.getAccessToken();
  }
  /** Cancels device polling and closes owned HTTP resources; borrowed clients remain open. */
  close(): void {
    this.stopped.abort();
    this.cache.close();
    this.last = this.persisted = undefined;
    this.rejectedRefresh = undefined;
    if (!this.options.httpClient && this.http instanceof DefaultHttpClient) this.http.close();
  }
  private ensureOpen(): void {
    if (this.stopped.signal.aborted)
      throw new CredentialException('Human provider is closed', 'Closed');
  }
  private async request(
    form: Record<string, string>,
    endpoint = this.config.tokenEndpoint,
    deadline?: number,
  ): Promise<unknown> {
    return this.interruptible((signal) => this.sendForm(form, endpoint, signal), deadline);
  }
  private async sendForm(
    form: Record<string, string>,
    endpoint: string,
    signal: AbortSignal,
  ): Promise<unknown> {
    const response = await this.http.send({
      url: endpoint,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(form).toString(),
      userAgent: { configuration: this.options.httpConfiguration },
      signal,
    });
    return parseJson(response);
  }
  private ensureWithinDeadline(deadline?: number): void {
    this.ensureOpen();
    if (deadline !== undefined && performance.now() >= deadline)
      throw new CredentialException('Device authorization expired', 'DeviceAuthorizationTimeout');
  }
  private async interruptible<T>(
    action: (signal: AbortSignal) => T | Promise<T>,
    deadline?: number,
    abortOnCompletion = false,
  ): Promise<T> {
    this.ensureWithinDeadline(deadline);
    const controller = new AbortController();
    const cancel = () => controller.abort();
    this.stopped.signal.addEventListener('abort', cancel, { once: true });
    const timer =
      deadline === undefined
        ? undefined
        : setTimeout(cancel, Math.max(0, Math.ceil(deadline - performance.now())));
    let interrupted: (() => void) | undefined;
    try {
      const cancellation = new Promise<never>((_, reject) => {
        interrupted = () => {
          const error = this.stopped.signal.aborted
            ? new CredentialException('Human provider is closed', 'Closed')
            : new CredentialException('Device authorization expired', 'DeviceAuthorizationTimeout');
          reject(error);
        };
        controller.signal.addEventListener('abort', interrupted, { once: true });
      });
      const operation = Promise.resolve().then(() => {
        this.ensureWithinDeadline(deadline);
        return action(controller.signal);
      });
      const result = await Promise.race([operation, cancellation]);
      this.ensureWithinDeadline(deadline);
      return result;
    } finally {
      clearTimeout(timer);
      this.stopped.signal.removeEventListener('abort', cancel);
      if (interrupted) controller.signal.removeEventListener('abort', interrupted);
      if (abortOnCompletion) controller.abort();
    }
  }
  private parseHuman(value: unknown, started: number, previousRefresh?: string): HumanCredential {
    const token = parseTokenResponse(value, started);
    const raw = record(value);
    for (const field of ['refresh_token', 'id_token'] as const)
      if (raw[field] !== undefined && (typeof raw[field] !== 'string' || !raw[field]))
        throw new CredentialException('Invalid human token response', 'InvalidTokenResponse');
    return {
      ...token,
      refreshToken: (raw.refresh_token as string | undefined) ?? previousRefresh,
      idToken: raw.id_token as string | undefined,
    };
  }
  private async acquire(): Promise<HumanCredential> {
    const restoring = !this.loaded;
    if (restoring) {
      const cached = await this.session?.read();
      this.ensureOpen();
      this.last = this.persisted = cached?.token;
      this.sessionId = cached?.sessionId;
      this.loaded = true;
      if (this.last && this.isFresh(this.last)) return this.last;
    }
    const previous = this.last?.refreshToken;
    if (previous) {
      if (this.rejectedRefresh !== previous) {
        const refreshed = await this.tryRefresh(this.last!, restoring);
        if (refreshed) return refreshed;
        this.rejectedRefresh = previous;
      }
      const latest = await this.waitForRotatedSession(previous);
      if (latest) {
        this.last = this.persisted = latest;
        if (this.isFresh(latest)) return latest;
        const recovered = await this.tryRefresh(latest, true);
        if (recovered) return recovered;
        this.rejectedRefresh = latest.refreshToken;
      }
    }
    const token = await this.authorize();
    this.ensureOpen();
    this.last = this.persisted = undefined;
    this.rejectedRefresh = undefined;
    this.sessionId = randomUUID();
    return token;
  }
  private async waitForRotatedSession(rejected: string): Promise<HumanCredential | undefined> {
    const deadline = performance.now() + rotationWaitLimitMs;
    let interval = 50;
    for (;;) {
      const cached = await this.session?.read();
      this.ensureOpen();
      if (!cached || cached.sessionId !== this.sessionId || !cached.token.refreshToken)
        return undefined;
      const refresh = cached.token.refreshToken;
      if (refresh !== rejected && refresh !== this.persisted?.refreshToken) return cached.token;
      // The server may have rotated a peer's token before the peer can persist its response.
      const remaining = deadline - performance.now();
      if (remaining <= 0) return undefined;
      await this.interruptible((signal) =>
        delay(Math.min(interval, remaining), undefined, { signal }),
      );
      interval *= 2;
    }
  }
  private isFresh(token: HumanCredential): boolean {
    const margin = token.refreshToken ? (token.expiresIn * 1000) / 3 : 0;
    return token.expiresAt * 1000 > Date.now() + margin;
  }
  private async tryRefresh(
    previous: HumanCredential,
    fromDisk: boolean,
  ): Promise<HumanCredential | undefined> {
    const refreshToken = previous.refreshToken!;
    const started = Date.now();
    try {
      const value = await this.request({
        grant_type: 'refresh_token',
        client_id: this.config.clientId,
        refresh_token: refreshToken,
      });
      const token = this.parseHuman(value, started, refreshToken);
      this.rejectedRefresh = undefined;
      return token;
    } catch (error) {
      this.ensureOpen();
      if (
        error instanceof ClientException &&
        (error.statusCode === undefined || error.statusCode === 400) &&
        error.errorCode === 'invalid_grant'
      )
        return undefined;
      const transient =
        error instanceof HttpException ||
        error instanceof ServerException ||
        (error instanceof ClientException &&
          (error.statusCode === 408 || error.statusCode === 429));
      if (
        fromDisk &&
        this.options.cache?.failureMode !== 'STRICT' &&
        transient &&
        previous.expiresAt * 1000 > Date.now()
      )
        return previous;
      throw error;
    }
  }
  private async authorize(): Promise<HumanCredential> {
    if (!this.options.userCodeHandler) interactiveOutput();
    const requested = performance.now();
    let deadline = requested + deviceWaitLimitMs;
    const device = record(
      await this.request(
        { client_id: this.config.clientId, scope: 'openid offline_access' },
        this.config.deviceAuthorizationEndpoint,
        deadline,
      ),
    );
    const verification = device.verification_uri_complete ?? device.verification_uri;
    const userCode = device.user_code ?? '';
    required(device.device_code, 'device authorization field');
    required(verification, 'device verification URI');
    if (!device.verification_uri_complete) required(userCode, 'device user code');
    for (const value of [device.device_code, verification, userCode]) {
      if (typeof value !== 'string' || /[\x00-\x1f\x7f]/.test(value))
        throw new CredentialException('Invalid device response', 'InvalidDeviceCodeResponse');
    }
    for (const uri of [device.verification_uri, device.verification_uri_complete]) {
      if (uri === undefined) continue;
      try {
        if (typeof uri !== 'string' || /[\x00-\x1f\x7f]/.test(uri)) throw new Error();
        const parsed = new URL(uri);
        if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password)
          throw new Error();
      } catch {
        throw new CredentialException(
          'Invalid device verification URI',
          'InvalidDeviceCodeResponse',
        );
      }
    }
    const expires = device.expires_in === undefined ? deviceWaitLimitMs / 1000 : device.expires_in;
    const interval = device.interval === undefined ? 5 : device.interval;
    for (const value of [expires, interval])
      if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0)
        throw new CredentialException(
          'Invalid device authorization timing',
          'InvalidDeviceCodeResponse',
        );
    deadline = Math.min(deadline, requested + (expires as number) * 1000);
    if (device.expires_at !== undefined) {
      if (
        typeof device.expires_at !== 'number' ||
        !Number.isFinite(device.expires_at) ||
        device.expires_at * 1000 <= Date.now()
      )
        throw new CredentialException(
          'Invalid device authorization timing',
          'InvalidDeviceCodeResponse',
        );
      deadline = Math.min(deadline, performance.now() + device.expires_at * 1000 - Date.now());
    }
    const prompt = Object.freeze({
      verificationUri: verification,
      userCode: userCode as string,
    });
    return this.interruptible(
      async (signal) => {
        const handler = this.options.userCodeHandler;
        if (!handler) {
          interactiveOutput().write(
            `Open ${prompt.verificationUri} in your browser and enter code ${prompt.userCode}\n`,
          );
          return this.poll(device.device_code as string, interval as number, deadline, signal);
        }
        const displayed = handler(prompt, signal);
        const polling = this.poll(
          device.device_code as string,
          interval as number,
          deadline,
          signal,
        );
        // A UI promise may settle only after the completion signal dismisses the prompt.
        return Promise.race([polling, Promise.resolve(displayed).then(() => polling)]);
      },
      deadline,
      true,
    );
  }
  private async poll(
    deviceCode: string,
    interval: number,
    deadline: number,
    signal: AbortSignal,
  ): Promise<HumanCredential> {
    for (;;) {
      this.ensureWithinDeadline(deadline);
      const remaining = deadline - performance.now();
      try {
        await delay(Math.min(interval * 1000, remaining), undefined, {
          signal,
        });
      } catch {
        this.ensureOpen();
        throw new CredentialException('Device wait failed', 'DeviceAuthorizationFailed');
      }
      this.ensureWithinDeadline(deadline);
      const started = Date.now();
      try {
        const value = await this.sendForm(
          {
            grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
            client_id: this.config.clientId,
            device_code: deviceCode,
          },
          this.config.tokenEndpoint,
          signal,
        );
        return this.parseHuman(value, started);
      } catch (error) {
        if (
          !(error instanceof ClientException) ||
          (error.statusCode !== undefined && error.statusCode !== 400)
        )
          throw error;
        if (error.errorCode === 'slow_down') interval += 5;
        else if (error.errorCode !== 'authorization_pending') throw error;
      }
    }
  }
}
