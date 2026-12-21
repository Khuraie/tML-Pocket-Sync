export interface GroupRow {
  id: string;
  name: string;
  invite_code: string;
  owner_id: string;
  software: string;
  software_version: string | null;
  world_name: string | null;
  world_revision: number;
  world_sha256: string | null;
  world_size_bytes: number;
  world_updated_at: number | null;
  world_updated_by: string | null;
  mod_manifest_json: string | null;
  mod_manifest_revision: number;
  host_user_id: string | null;
  host_lease_token: string | null;
  host_lease_expires_at: number | null;
  host_address: string | null;
  host_started_at: number | null;
  created_at: number;
  host_username?: string | null;
}

export interface MemberRow {
  role: "owner" | "member";
}

export async function getMembership(
  db: D1Database,
  groupId: string,
  userId: string,
): Promise<MemberRow | null> {
  return db
    .prepare("SELECT role FROM group_members WHERE group_id = ? AND user_id = ?")
    .bind(groupId, userId)
    .first<MemberRow>();
}

export async function getGroupWithHost(
  db: D1Database,
  groupId: string,
): Promise<GroupRow | null> {
  return db
    .prepare(
      `SELECT g.*, u.username AS host_username
       FROM groups g
       LEFT JOIN users u ON u.id = g.host_user_id
       WHERE g.id = ?`,
    )
    .bind(groupId)
    .first<GroupRow>();
}

export function formatHostStatus(group: GroupRow, nowMs: number) {
  const active =
    Boolean(group.host_user_id) &&
    group.host_lease_expires_at !== null &&
    group.host_lease_expires_at > nowMs;

  if (!active) {
    return { active: false as const };
  }

  return {
    active: true as const,
    userId: group.host_user_id!,
    username: group.host_username ?? null,
    address: group.host_address,
    startedAt: group.host_started_at,
    leaseExpiresAt: group.host_lease_expires_at!,
  };
}

const DAY_MS = 24 * 60 * 60 * 1000;

export interface ExpiryPolicy {
  worldExpiryDays: number;
  worldExpiryWarningDays: number;
}

export function formatWorldExpiry(
  group: Pick<GroupRow, "world_revision" | "world_updated_at">,
  nowMs: number,
  policy: ExpiryPolicy,
) {
  if (policy.worldExpiryDays <= 0 || group.world_revision <= 0 || group.world_updated_at === null) {
    return { expiresAt: null, expiryWarning: null };
  }
  const expiresAt = group.world_updated_at + policy.worldExpiryDays * DAY_MS;
  const remainingMs = Math.max(0, expiresAt - nowMs);
  const warningWindowMs = policy.worldExpiryWarningDays * DAY_MS;

  if (remainingMs > warningWindowMs) {
    return { expiresAt, expiryWarning: null };
  }

  const daysRemaining = Math.max(1, Math.ceil(remainingMs / DAY_MS));
  return {
    expiresAt,
    expiryWarning: {
      expiresAt,
      daysRemaining,
      message:
        remainingMs === 0
          ? "World cloud backup is due for expiry due to inactivity. Host, tap Keep Alive, or export a local backup immediately."
          : `World cloud backup will expire in ${daysRemaining} day(s) due to inactivity. Host, tap Keep Alive, or export a local backup before then.`,
    },
  };
}

export function formatGroupSummary(
  group: GroupRow,
  role: string,
  nowMs: number,
  expiryPolicy: ExpiryPolicy = { worldExpiryDays: 30, worldExpiryWarningDays: 7 },
) {
  const { expiresAt, expiryWarning } = formatWorldExpiry(group, nowMs, expiryPolicy);
  return {
    id: group.id,
    name: group.name,
    role,
    ownerId: group.owner_id,
    inviteCode: group.invite_code,
    software: group.software,
    softwareVersion: group.software_version,
    world: {
      name: group.world_name,
      revision: group.world_revision,
      sha256: group.world_sha256,
      sizeBytes: group.world_size_bytes,
      updatedAt: group.world_updated_at,
      updatedBy: group.world_updated_by,
      expiresAt,
      expiryWarning,
    },
    modManifestRevision: group.mod_manifest_revision,
    host: formatHostStatus(group, nowMs),
    createdAt: group.created_at,
  };
}
