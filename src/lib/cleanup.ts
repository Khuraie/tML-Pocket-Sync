import { getConfig, type Env } from "../types";

const DAY_MS = 24 * 60 * 60 * 1000;

export interface CleanupSummary {
  expiredGroups: number;
  deletedSnapshots: number;
  deletedRefreshTokens: number;
}

/**
 * Deletes world snapshots for groups inactive past WORLD_EXPIRY_DAYS (skipping any
 * group currently being hosted) and sweeps expired refresh tokens.
 */
export async function purgeExpiredData(env: Env, nowMs = Date.now()): Promise<CleanupSummary> {
  const { worldExpiryDays } = getConfig(env);

  const tokenDel = await env.DB.prepare("DELETE FROM refresh_tokens WHERE expires_at <= ?")
    .bind(nowMs)
    .run();
  const deletedRefreshTokens = tokenDel.meta?.changes ?? 0;

  if (worldExpiryDays <= 0) {
    return { expiredGroups: 0, deletedSnapshots: 0, deletedRefreshTokens };
  }

  const cutoff = nowMs - worldExpiryDays * DAY_MS;
  const staleGroups = await env.DB.prepare(
    `SELECT id FROM groups
     WHERE world_revision > 0
       AND world_updated_at IS NOT NULL
       AND world_updated_at <= ?
       AND (host_lease_expires_at IS NULL OR host_lease_expires_at <= ?)`,
  )
    .bind(cutoff, nowMs)
    .all<{ id: string }>();

  let deletedSnapshots = 0;
  for (const g of staleGroups.results) {
    const snaps = await env.DB.prepare("SELECT r2_key FROM world_snapshots WHERE group_id = ?")
      .bind(g.id)
      .all<{ r2_key: string }>();

    if (snaps.results.length > 0) {
      await Promise.allSettled(snaps.results.map((s) => env.BUCKET.delete(s.r2_key)));
      deletedSnapshots += snaps.results.length;
    }

    await env.DB.batch([
      env.DB.prepare("DELETE FROM world_snapshots WHERE group_id = ?").bind(g.id),
      env.DB.prepare(
        `UPDATE groups
         SET world_revision = 0,
             world_sha256 = NULL,
             world_size_bytes = 0,
             world_updated_at = NULL,
             world_updated_by = NULL
         WHERE id = ?`,
      ).bind(g.id),
    ]);
  }

  return {
    expiredGroups: staleGroups.results.length,
    deletedSnapshots,
    deletedRefreshTokens,
  };
}
