export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  JWT_SECRET: string;
  LEASE_TTL_SECONDS?: string;
  MAX_SNAPSHOTS_PER_GROUP?: string;
  MAX_UPLOAD_BYTES?: string;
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
  return {
    leaseTtlSeconds: Math.max(30, parseInt(env.LEASE_TTL_SECONDS ?? "90", 10) || 90),
    maxSnapshotsPerGroup: Math.max(1, parseInt(env.MAX_SNAPSHOTS_PER_GROUP ?? "5", 10) || 5),
    maxUploadBytes: Math.max(1024 * 1024, parseInt(env.MAX_UPLOAD_BYTES ?? "94371840", 10) || 94371840),
  };
}
