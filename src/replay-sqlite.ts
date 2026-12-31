/**
 * Optional persistent replay store backed by Node's built-in `node:sqlite` (`DatabaseSync`).
 * Opt-in subpath export `@pomi/a2a/replay-sqlite`; never imported from `src/index.ts`, so the root
 * entrypoint stays free of Node-SQLite coupling for Edge and WebCrypto-only runtimes.
 *
 * Implements the flat `ReplayStore` interface from `src/jws.ts` with the same fail-closed rules as
 * `ReplayCache`: unexpired `jti` records are never evicted to admit new tokens, and storage errors,
 * a full store, or a closed store reject the token.
 *
 * Requires Node.js with `node:sqlite` available without a flag (Node.js 22.13+ / 23.4+).
 * Written in flat, interface-based Go style for straightforward Go portability.
 */
import { DatabaseSync } from "node:sqlite";
import type { ReplayStore } from "./jws.ts";
import type { JtiConsumer } from "./poppy.ts";

export interface SqliteReplayStoreOptions {
  /** SQLite file path, or `:memory:` (default) for a process-local store. */
  path?: string;
  /** Maximum number of stored entries, expired or not. Values below 16 are raised to 16. */
  maxEntries?: number;
  /** Milliseconds to wait for a lock held by another connection. Default 5,000. */
  busyTimeoutMs?: number;
}

export const SQLITE_REPLAY_DEFAULT_PATH = ":memory:";
export const SQLITE_REPLAY_DEFAULT_BUSY_TIMEOUT_MS = 5_000;

const DEFAULT_REPLAY_CACHE_MAX_ENTRIES = 10_000;
const MIN_REPLAY_CACHE_MAX_ENTRIES = 16;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pomi_replay_jti (
  key TEXT PRIMARY KEY,
  expires_at_ms REAL NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS pomi_replay_jti_expires_at_ms ON pomi_replay_jti (expires_at_ms);
`;

function normalizeMaxEntries(maxEntries: number | undefined): number {
  if (maxEntries === undefined) {
    return DEFAULT_REPLAY_CACHE_MAX_ENTRIES;
  }
  if (!Number.isFinite(maxEntries)) {
    return maxEntries === Number.NEGATIVE_INFINITY
      ? MIN_REPLAY_CACHE_MAX_ENTRIES
      : DEFAULT_REPLAY_CACHE_MAX_ENTRIES;
  }
  const floored = Math.floor(maxEntries);
  return floored < MIN_REPLAY_CACHE_MAX_ENTRIES ? MIN_REPLAY_CACHE_MAX_ENTRIES : floored;
}

function normalizeBusyTimeout(timeoutMs: number | undefined): number {
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
    return SQLITE_REPLAY_DEFAULT_BUSY_TIMEOUT_MS;
  }
  return Math.floor(timeoutMs);
}

function readCount(row: Record<string, unknown> | undefined): number {
  const value = row?.n;
  if (typeof value === "bigint") {
    return Number(value);
  }
  return typeof value === "number" ? value : Number.NaN;
}

function readChanges(changes: number | bigint): number {
  return typeof changes === "bigint" ? Number(changes) : changes;
}

/**
 * Persistent, fail-closed replay store keyed by single-use `jti` keys (for example `${iss}:${jti}`).
 * Each `consume()` runs in one `BEGIN IMMEDIATE` transaction, so separate connections and
 * processes that share one database file cannot both consume the same key.
 */
export class SqliteReplayStore implements ReplayStore {
  private readonly db: DatabaseSync;
  private readonly maxEntries: number;
  private closed: boolean;

  constructor(options: SqliteReplayStoreOptions = {}) {
    const path = options.path ?? SQLITE_REPLAY_DEFAULT_PATH;
    if (typeof path !== "string" || !path) {
      throw new TypeError("SqliteReplayStore path must be a non-empty string");
    }
    this.maxEntries = normalizeMaxEntries(options.maxEntries);
    this.closed = false;
    this.db = new DatabaseSync(path, { timeout: normalizeBusyTimeout(options.busyTimeoutMs) });
    try {
      if (path !== SQLITE_REPLAY_DEFAULT_PATH) {
        this.db.exec("PRAGMA journal_mode = WAL;");
      }
      this.db.exec(SCHEMA_SQL);
    } catch (error) {
      this.db.close();
      this.closed = true;
      throw error;
    }
  }

  /** Configured capacity after applying the same minimum as `ReplayCache`. */
  get capacity(): number {
    return this.maxEntries;
  }

  /**
   * Records a unique key until `expiresAtMs`.
   * Returns `false` if inputs are invalid or already expired, if the key is already active
   * (`existing > nowMs`), if the store is full of unexpired entries, or if any storage
   * operation fails (fail-closed).
   */
  consume(key: string, expiresAtMs: number, nowMs = Date.now()): boolean {
    if (
      typeof key !== "string" ||
      !key ||
      !Number.isFinite(expiresAtMs) ||
      !Number.isFinite(nowMs) ||
      expiresAtMs <= nowMs
    ) {
      return false;
    }
    if (this.closed) {
      return false;
    }

    let inTransaction = false;
    try {
      this.db.exec("BEGIN IMMEDIATE");
      inTransaction = true;

      const existing = this.db
        .prepare("SELECT expires_at_ms FROM pomi_replay_jti WHERE key = ?")
        .get(key) as { expires_at_ms?: unknown } | undefined;
      if (existing !== undefined) {
        const existingExpiry = existing.expires_at_ms;
        // A row whose expiry cannot be read is treated as still active (fail-closed).
        if (typeof existingExpiry !== "number" || !(existingExpiry <= nowMs)) {
          this.db.exec("COMMIT");
          inTransaction = false;
          return false;
        }
        this.db.prepare("DELETE FROM pomi_replay_jti WHERE key = ?").run(key);
      }

      let stored = readCount(
        this.db.prepare("SELECT COUNT(*) AS n FROM pomi_replay_jti").get() as
          | Record<string, unknown>
          | undefined,
      );
      if (!Number.isFinite(stored)) {
        throw new Error("replay store count unavailable");
      }
      if (stored >= this.maxEntries) {
        this.db.prepare("DELETE FROM pomi_replay_jti WHERE expires_at_ms <= ?").run(nowMs);
        stored = readCount(
          this.db.prepare("SELECT COUNT(*) AS n FROM pomi_replay_jti").get() as
            | Record<string, unknown>
            | undefined,
        );
        if (!Number.isFinite(stored) || stored >= this.maxEntries) {
          this.db.exec("COMMIT");
          inTransaction = false;
          return false;
        }
      }

      // Conflict check: insert only when no row holds this key. Inside BEGIN IMMEDIATE no other
      // writer can insert between the check above and this statement.
      const inserted = this.db
        .prepare(
          "INSERT INTO pomi_replay_jti (key, expires_at_ms) VALUES (?, ?) ON CONFLICT(key) DO NOTHING",
        )
        .run(key, expiresAtMs);
      const accepted = readChanges(inserted.changes) === 1;
      this.db.exec("COMMIT");
      inTransaction = false;
      return accepted;
    } catch {
      if (inTransaction) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // The transaction may already be gone; the token is rejected either way.
        }
      }
      return false;
    }
  }

  /** Removes all expired entries (`expires_at_ms <= nowMs`) and returns how many were pruned. */
  prune(nowMs = Date.now()): number {
    if (!Number.isFinite(nowMs) || this.closed) {
      return 0;
    }
    try {
      const result = this.db
        .prepare("DELETE FROM pomi_replay_jti WHERE expires_at_ms <= ?")
        .run(nowMs);
      return readChanges(result.changes);
    } catch {
      return 0;
    }
  }

  /** Number of stored entries, including expired ones not yet pruned. Returns 0 if unavailable. */
  count(): number {
    if (this.closed) {
      return 0;
    }
    try {
      const stored = readCount(
        this.db.prepare("SELECT COUNT(*) AS n FROM pomi_replay_jti").get() as
          | Record<string, unknown>
          | undefined,
      );
      return Number.isFinite(stored) ? stored : 0;
    } catch {
      return 0;
    }
  }

  get size(): number {
    return this.count();
  }

  /** Returns a `JtiConsumer` for `consumeJti`, using `nowMs` when given (useful in tests). */
  asJtiConsumer(nowMs?: number): JtiConsumer {
    return (key: string, expiresAtMs: number): boolean => this.consume(key, expiresAtMs, nowMs);
  }

  /** Closes the database. Later `consume()` calls return `false`. Safe to call more than once. */
  close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    try {
      this.db.close();
    } catch {
      // Already closed by the runtime.
    }
  }
}

/** Creates a `SqliteReplayStore`. Throws if the database cannot be opened or initialized. */
export function createSqliteReplayStore(options: SqliteReplayStoreOptions = {}): SqliteReplayStore {
  return new SqliteReplayStore(options);
}
