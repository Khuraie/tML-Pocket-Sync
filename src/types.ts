export type PasswordAuthMode = "true" | "login_only" | "false";

export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  JWT_SECRET: string;
  ADMIN_SECRET?: string;
  LEASE_TTL_SECONDS?: string;
  MAX_SNAPSHOTS_PER_GROUP?: string;
  MAX_UPLOAD_BYTES?: string;
  MAX_USER_STORAGE_BYTES?: string;
  MAX_TOTAL_STORAGE_BYTES?: string;
  MAX_GROUPS_PER_USER?: string;
  MIN_WORLD_SYNC_INTERVAL_SECONDS?: string;
  ALLOW_CUSTOM_MOD_UPLOADS?: string;
  WORLD_EXPIRY_DAYS?: string;
  WORLD_EXPIRY_WARNING_DAYS?: string;
  ROLLBACK_TRIM_DAYS?: string;
  DISCORD_CLIENT_ID?: string;
  DISCORD_CLIENT_SECRET?: string;
  DISCORD_MIN_ACCOUNT_AGE_DAYS?: string;
  DISCORD_REQUIRED_GUILD_ID?: string;
  DISCORD_GUILD_INVITE_URL?: string;
  ALLOW_PASSWORD_AUTH?: string;
}

export interface AuthUser {
  id: string;
  username: string;
}

export interface AppVariables {
  user: AuthUser;
  now: () => number;
  fetchFn: typeof fetch;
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
  const parseBool = (raw: string | undefined, fallback: boolean) => {
    if (raw === undefined) return fallback;
    const v = raw.trim().toLowerCase();
    if (v === "true" || v === "1" || v === "yes") return true;
    if (v === "false" || v === "0" || v === "no") return false;
    return fallback;
  };

  const discordClientId = env.DISCORD_CLIENT_ID?.trim() || "";
  const discordClientSecret = env.DISCORD_CLIENT_SECRET?.trim() || "";
  const discordEnabled = Boolean(discordClientId && discordClientSecret);

  const rawPasswordMode = env.ALLOW_PASSWORD_AUTH?.trim().toLowerCase();
  const passwordAuthMode: PasswordAuthMode =
    rawPasswordMode === "true" || rawPasswordMode === "login_only" || rawPasswordMode === "false"
      ? rawPasswordMode
      : discordEnabled
        ? "login_only"
        : "true";

  return {
    leaseTtlSeconds: Math.max(30, parseNonNeg(env.LEASE_TTL_SECONDS, 180)),
    maxSnapshotsPerGroup: Math.max(1, parseNonNeg(env.MAX_SNAPSHOTS_PER_GROUP, 2)),
    maxUploadBytes: Math.max(1024, parseNonNeg(env.MAX_UPLOAD_BYTES, 41943040)),
    maxUserStorageBytes: Math.max(1024, parseNonNeg(env.MAX_USER_STORAGE_BYTES, 83886080)),
    maxTotalStorageBytes: Math.max(1024, parseNonNeg(env.MAX_TOTAL_STORAGE_BYTES, 8589934592)),
    maxGroupsPerUser: Math.max(1, parseNonNeg(env.MAX_GROUPS_PER_USER, 5)),
    minWorldSyncIntervalSeconds: parseNonNeg(env.MIN_WORLD_SYNC_INTERVAL_SECONDS, 30),
    allowCustomModUploads: parseBool(env.ALLOW_CUSTOM_MOD_UPLOADS, false),
    worldExpiryDays: parseNonNeg(env.WORLD_EXPIRY_DAYS, 30),
    worldExpiryWarningDays: parseNonNeg(env.WORLD_EXPIRY_WARNING_DAYS, 7),
    rollbackTrimDays: parseNonNeg(env.ROLLBACK_TRIM_DAYS, 7),
    discordEnabled,
    discordClientId,
    discordClientSecret,
    discordMinAccountAgeDays: parseNonNeg(env.DISCORD_MIN_ACCOUNT_AGE_DAYS, 14),
    discordRequiredGuildId: env.DISCORD_REQUIRED_GUILD_ID?.trim() || null,
    discordGuildInviteUrl: env.DISCORD_GUILD_INVITE_URL?.trim() || null,
    passwordAuthMode,
    passwordRegisterEnabled: passwordAuthMode === "true",
    passwordLoginEnabled: passwordAuthMode !== "false",
  };
}
