import { constants } from 'node:fs';
import {
  mkdir,
  open,
  readdir,
  realpath,
  rename,
  stat,
  unlink,
  type FileHandle,
} from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import type { HumanCredential } from './human-federated-oidc-token-provider';

/** Internal private POSIX session storage; credentials never enter diagnostics. */
export class HumanSessionCache {
  constructor(
    private readonly identity: Readonly<Record<string, string>>,
    private readonly path?: string,
  ) {}

  private location(): string {
    const explicit = this.path || process.env.CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH;
    if (explicit) return resolve(explicit);
    const digest = createHash('sha256').update(JSON.stringify(this.identity)).digest('hex');
    return join(homedir(), '.cloud_idaas', 'human-cache', `node-${digest}.json`);
  }

  private async directory(path: string, create: boolean): Promise<FileHandle> {
    if (process.platform === 'win32' || !process.getuid)
      throw new Error('Private cache unavailable');
    if (create) await mkdir(dirname(path), { mode: 0o700, recursive: true });
    const handle = await open(
      dirname(path),
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
    const info = await handle.stat();
    if (info.uid !== process.getuid() || (info.mode & 0o077) !== 0) {
      await handle.close();
      throw new Error('Cache directory is not private');
    }
    return handle;
  }

  private async target(path: string, directory: FileHandle): Promise<string> {
    const parent = await realpath(dirname(path));
    const expected = await directory.stat();
    const actual = await stat(parent);
    if (expected.dev !== actual.dev || expected.ino !== actual.ino)
      throw new Error('Cache directory changed');
    // A private child must not sit below a directory replaceable by another user.
    // Root-owned sticky temporary directories preserve ownership of their entries.
    for (let current = parent; ; current = dirname(current)) {
      const info = await stat(current);
      if (
        (info.uid !== process.getuid!() && info.uid !== 0) ||
        ((info.mode & 0o022) !== 0 && (info.mode & 0o1000) === 0)
      )
        throw new Error('Cache ancestor is not trusted');
      if (dirname(current) === current) break;
    }
    return join(parent, basename(path));
  }

  async read(): Promise<{ sessionId: string; token: HumanCredential } | undefined> {
    let directory: FileHandle | undefined;
    let file: FileHandle | undefined;
    try {
      const path = this.location();
      directory = await this.directory(path, false);
      file = await open(
        await this.target(path, directory),
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
      const info = await file.stat();
      if (
        !info.isFile() ||
        info.uid !== process.getuid!() ||
        (info.mode & 0o077) !== 0 ||
        info.size > 1048576
      )
        return undefined;
      const buffer = Buffer.alloc(1048577);
      const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
      if (bytesRead > 1048576) return undefined;
      const payload: unknown = JSON.parse(buffer.subarray(0, bytesRead).toString('utf8'));
      if (!payload || typeof payload !== 'object') return undefined;
      const value = payload as { identity?: unknown; token?: unknown; sessionId?: unknown };
      if (JSON.stringify(value.identity) !== JSON.stringify(this.identity)) return undefined;
      const token = this.token(value.token);
      if (!token) return undefined;
      // Older bound caches acquire the same session ID in each upgrading process.
      const sessionId =
        value.sessionId === undefined
          ? createHash('sha256')
              .update('human-session:')
              .update(token.refreshToken ?? token.accessToken)
              .digest('hex')
          : value.sessionId;
      if (typeof sessionId !== 'string' || !sessionId.trim()) return undefined;
      return { sessionId, token };
    } catch {
      return undefined;
    } finally {
      await file?.close();
      await directory?.close();
    }
  }

  private token(value: unknown): HumanCredential | undefined {
    if (!value || typeof value !== 'object') return undefined;
    const token = value as Record<string, unknown>;
    if (
      typeof token.accessToken !== 'string' ||
      !token.accessToken.trim() ||
      token.tokenType !== 'Bearer'
    )
      return undefined;
    if (!positiveTime(token.expiresAt) || !positiveTime(token.expiresIn)) return undefined;
    if (!optionalToken(token.refreshToken) || !optionalToken(token.idToken)) return undefined;
    return {
      accessToken: token.accessToken,
      tokenType: token.tokenType,
      expiresAt: token.expiresAt,
      expiresIn: token.expiresIn,
      refreshToken: token.refreshToken,
      idToken: token.idToken,
    };
  }

  // Node has no portable flock. Each writer owns a unique marker until rename
  // completes. Competing writers withdraw and retry; only a sole writer enters.
  private async claim(target: string): Promise<string> {
    const dir = dirname(target);
    const prefix = '.' + basename(target) + '.writer-';
    const name = prefix + process.pid + '-' + randomUUID();
    const marker = join(dir, name);
    const deadline = performance.now() + 1500;
    do {
      await (await open(marker, 'wx', 0o600)).close();
      let acquired = false;
      try {
        acquired = !(await this.hasOtherWriter(dir, prefix, name));
        if (acquired) return marker;
      } finally {
        if (!acquired) await unlink(marker);
      }
      await delay(10 + Math.random() * 40);
    } while (performance.now() < deadline);
    throw new Error('Private session cache is busy');
  }

  private async hasOtherWriter(dir: string, prefix: string, own: string): Promise<boolean> {
    for (const entry of await readdir(dir)) {
      if (entry === own || !entry.startsWith(prefix)) continue;
      const pid = Number(entry.slice(prefix.length).split('-')[0]);
      if (!Number.isSafeInteger(pid) || pid <= 0) continue;
      try {
        process.kill(pid, 0);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') {
          // Each marker is unique to one write, so a dead owner's name is never reused.
          await unlink(join(dir, entry)).catch(() => undefined);
          continue;
        }
      }
      return true;
    }
    return false;
  }

  async write(
    token: HumanCredential,
    sessionId: string = randomUUID(),
    expected?: HumanCredential | null,
  ): Promise<boolean> {
    let directory: FileHandle | undefined;
    let temporary: string | undefined;
    let marker: string | undefined;
    try {
      const path = this.location();
      directory = await this.directory(path, true);
      const target = await this.target(path, directory);
      marker = await this.claim(target);
      if (expected) {
        const current = await this.read();
        if (
          !current ||
          current.sessionId !== sessionId ||
          current.token.refreshToken !== expected.refreshToken ||
          (token.refreshToken === expected.refreshToken &&
            (current.token.accessToken !== expected.accessToken ||
              current.token.expiresAt !== expected.expiresAt))
        )
          return false;
      }
      let existing: FileHandle | undefined;
      try {
        existing = await open(
          target,
          constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
        );
        // No prior write succeeded. Only create a missing file in this case.
        if (expected === null) return false;
        const info = await existing.stat();
        if (!info.isFile() || info.uid !== process.getuid!() || (info.mode & 0o077) !== 0)
          return false;
      } catch (error) {
        if (!error || typeof error !== 'object' || !('code' in error) || error.code !== 'ENOENT')
          return false;
      } finally {
        await existing?.close();
      }
      temporary = join(dirname(target), `.session-${randomUUID()}`);
      const file = await open(
        temporary,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
        0o600,
      );
      try {
        await file.writeFile(JSON.stringify({ identity: this.identity, sessionId, token }));
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporary, target);
      temporary = undefined;
      return true;
    } catch {
      return false;
    } finally {
      if (temporary) await unlink(temporary).catch(() => undefined);
      if (marker) await unlink(marker).catch(() => undefined);
      await directory?.close();
    }
  }
}

function positiveTime(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0;
}

function optionalToken(value: unknown): value is string | undefined {
  return value === undefined || (typeof value === 'string' && value.length > 0);
}
