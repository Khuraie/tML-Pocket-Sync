import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createApp } from "../src/index";
import { sha256Hex } from "../src/lib/crypto";
import type { Env } from "../src/types";

const MIGRATIONS_DIR = resolve(process.cwd(), "migrations");
const MIGRATION_SQLS = readdirSync(MIGRATIONS_DIR)
  .filter((f) => f.endsWith(".sql"))
  .sort()
  .map((f) => readFileSync(resolve(MIGRATIONS_DIR, f), "utf8"));

/** Minimal D1Database shim backed by Node's built-in SQLite for deterministic integration tests. */
export function createTestD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");
  for (const sql of MIGRATION_SQLS) {
    db.exec(sql);
  }

  function makeStatement(sql: string, params: unknown[] = []): D1PreparedStatement {
    return {
      bind(...values: unknown[]) {
        return makeStatement(sql, values);
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        const stmt = db.prepare(sql);
        const row = stmt.get(...(params as never[])) as Record<string, unknown> | undefined;
        if (!row) return null;
        return (colName ? row[colName] : row) as T;
      },
      async run() {
        const stmt = db.prepare(sql);
        const info = stmt.run(...(params as never[]));
        return {
          success: true,
          results: [],
          meta: {
            changes: Number(info.changes),
            duration: 0,
            last_row_id: Number(info.lastInsertRowid),
            changed_db: Number(info.changes) > 0,
            size_after: 0,
            rows_read: 0,
            rows_written: Number(info.changes),
          },
        };
      },
      async all<T = Record<string, unknown>>() {
        const stmt = db.prepare(sql);
        const rows = stmt.all(...(params as never[])) as T[];
        return {
          success: true,
          results: rows,
          meta: {
            changes: 0,
            duration: 0,
            last_row_id: 0,
            changed_db: false,
            size_after: 0,
            rows_read: rows.length,
            rows_written: 0,
          },
        };
      },
      raw() {
        throw new Error("raw() not implemented in test shim");
      },
    } as unknown as D1PreparedStatement;
  }

  return {
    prepare(sql: string) {
      return makeStatement(sql);
    },
    async batch(statements: D1PreparedStatement[]) {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of statements) {
          out.push(await s.run());
        }
        db.exec("COMMIT");
        return out;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
  } as unknown as D1Database;
}

interface StoredBlob {
  bytes: Uint8Array;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
}

/** Minimal in-memory R2Bucket shim that enforces SHA-256 verification like production R2. */
export function createTestR2() {
  const store = new Map<string, StoredBlob>();

  const bucket = {
    async put(
      key: string,
      value: ReadableStream<Uint8Array> | ArrayBuffer | Uint8Array | string | null,
      options?: R2PutOptions,
    ) {
      let bytes: Uint8Array;
      if (value === null) {
        bytes = new Uint8Array(0);
      } else if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof Uint8Array) {
        bytes = value;
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value);
      } else {
        const chunks: Uint8Array[] = [];
        const reader = value.getReader();
        while (true) {
          const { done, value: chunk } = await reader.read();
          if (done) break;
          chunks.push(chunk);
        }
        const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
        bytes = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          bytes.set(c, offset);
          offset += c.byteLength;
        }
      }

      if (options?.sha256) {
        const actual = await sha256Hex(bytes);
        const expected =
          typeof options.sha256 === "string"
            ? options.sha256.toLowerCase()
            : Buffer.from(options.sha256).toString("hex");
        if (actual !== expected) {
          throw new Error("R2 SHA-256 checksum mismatch");
        }
      }

      store.set(key, {
        bytes,
        httpMetadata: options?.httpMetadata as R2HTTPMetadata | undefined,
        customMetadata: options?.customMetadata,
      });

      return {
        key,
        size: bytes.byteLength,
        httpMetadata: options?.httpMetadata,
        customMetadata: options?.customMetadata,
      } as unknown as R2Object;
    },
    async get(key: string) {
      const entry = store.get(key);
      if (!entry) return null;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(entry.bytes);
          controller.close();
        },
      });
      return {
        key,
        size: entry.bytes.byteLength,
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        body,
      } as unknown as R2ObjectBody;
    },
    async delete(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        store.delete(k);
      }
    },
  } as unknown as R2Bucket;

  return { bucket, store };
}

export function createTestContext(
  overrides?: Partial<Env>,
  options?: { fetchFn?: typeof fetch },
) {
  let currentNow = Date.now();
  const db = createTestD1();
  const { bucket, store } = createTestR2();

  const env: Env = {
    DB: db,
    BUCKET: bucket,
    JWT_SECRET: "test-jwt-secret-must-be-at-least-32-chars-long",
    ADMIN_SECRET: "test-admin-secret-must-be-at-least-32-chars-long",
    LEASE_TTL_SECONDS: "90",
    MAX_SNAPSHOTS_PER_GROUP: "5",
    MAX_UPLOAD_BYTES: "10485760",
    MAX_USER_STORAGE_BYTES: "83886080",
    MAX_TOTAL_STORAGE_BYTES: "8589934592",
    MAX_GROUPS_PER_USER: "5",
    MIN_WORLD_SYNC_INTERVAL_SECONDS: "0",
    ALLOW_CUSTOM_MOD_UPLOADS: "true",
    WORLD_EXPIRY_DAYS: "30",
    WORLD_EXPIRY_WARNING_DAYS: "7",
    ROLLBACK_TRIM_DAYS: "7",
    DISCORD_MIN_ACCOUNT_AGE_DAYS: "14",
    ...overrides,
  };

  const app = createApp({ now: () => currentNow, fetchFn: options?.fetchFn });

  const req = (path: string, init?: RequestInit) =>
    app.fetch(new Request(`http://localhost${path}`, init), env);

  return {
    app,
    env,
    store,
    req,
    now: () => currentNow,
    advanceMs(ms: number) {
      currentNow += ms;
    },
  };
}
