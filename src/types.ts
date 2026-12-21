export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  JWT_SECRET: string;
  LEASE_TTL_SECONDS?: string;
  MAX_SNAPSHOTS_PER_GROUP?: string;
  MAX_UPLOAD_BYTES?: string;
  MAX_TOTAL_STORAGE_BYTES?: string;
  MAX_GROUPS_PER_USER?: string;
  MIN_WORLD_SYNC_INTERVAL_SECONDS?: string;
  WORLD_EXPIRY_DAYS?: string;
  WORLD_EXPIRY_WARNING_DAYS?: string;
}

export interface AuthUser {
  id: string;
  username: string;
}

export interface AppVariables {
  user: AuthUser;
  now: () => number;
}

export type AppEnv = {
  Bindings: Env;
  Variables: AppVariables;
};

export interface CustomModEntry {
  name: string;
  sha256: string;
  sizeBytes: number;
}

export interface ModManifest {
  enabled: string[];
  workshopIds: string[];
  customMods: CustomModEntry[];
}

export function getConfig(env: Env) {
  const parseNonNeg = (raw: string | undefined, fallback: number) => {
    if (raw === undefined) return fallback;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  };
  return {
    leaseTtlSeconds: Math.max(30, parseNonNeg(env.LEASE_TTL_SECONDS, 180)),
    maxSnapshotsPerGroup: Math.max(1, parseNonNeg(env.MAX_SNAPSHOTS_PER_GROUP, 2)),
    maxUploadBytes: Math.max(1024, parseNonNeg(env.MAX_UPLOAD_BYTES, 94371840)),
    maxTotalStorageBytes: Math.max(1024, parseNonNeg(env.MAX_TOTAL_STORAGE_BYTES, 8589934592)),
    maxGroupsPerUser: Math.max(1, parseNonNeg(env.MAX_GROUPS_PER_USER, 5)),
    minWorldSyncIntervalSeconds: parseNonNeg(env.MIN_WORLD_SYNC_INTERVAL_SECONDS, 30),
    worldExpiryDays: parseNonNeg(env.WORLD_EXPIRY_DAYS, 30),
    worldExpiryWarningDays: parseNonNeg(env.WORLD_EXPIRY_WARNING_DAYS, 7),
  };
}
