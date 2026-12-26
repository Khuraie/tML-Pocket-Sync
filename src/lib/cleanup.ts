import { getConfig, type Env, type ModManifest } from "../types";

const DAY_MS = 24 * 60 * 60 * 1000;
const ORPHAN_CUSTOM_MOD_GRACE_MS = 60 * 60 * 1000; // 1 hour

export interface CleanupSummary {
  expiredGroups: number;
  deletedSnapshots: number;
  trimmedRollbackSnapshots: number;
  deletedOrphanCustomMods: number;
  deletedRefreshTokens: number;
  deletedOAuthRecords: number;
}

/**
 * Daily self-healing maintenance:
 * 1. Sweeps expired refresh tokens and OAuth states/codes.
 * 2. Deletes all snapshots for groups inactive past WORLD_EXPIRY_DAYS (skipping hosted groups).
 * 3. Trims older rollback snapshots for groups idle past ROLLBACK_TRIM_DAYS (keeps latest only).
 * 4. Deletes orphaned custom_mods blobs not referenced by any group's mod manifest.
 */
export async function purgeExpiredData(env: Env, nowMs = Date.now()): Promise<CleanupSummary> {
  const { worldExpiryDays, rollbackTrimDays } = getConfig(env);

  const [tokenDel, stateDel, codeDel] = await Promise.all([
    env.DB.prepare("DELETE FROM refresh_tokens WHERE expires_at <= ?").bind(nowMs).run(),
    env.DB.prepare("DELETE FROM oauth_states WHERE expires_at <= ?").bind(nowMs).run(),
    env.DB.prepare("DELETE FROM oauth_login_codes WHERE expires_at <= ?").bind(nowMs).run(),
  ]);
  const deletedRefreshTokens = tokenDel.meta?.changes ?? 0;
  const deletedOAuthRecords = (stateDel.meta?.changes ?? 0) + (codeDel.meta?.changes ?? 0);

  let expiredGroups = 0;
  let deletedSnapshots = 0;

  if (worldExpiryDays > 0) {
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

    expiredGroups = staleGroups.results.length;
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
  }

  // Trim older rollback snapshots on idle groups (keeping latest snapshot intact)
  let trimmedRollbackSnapshots = 0;
  if (rollbackTrimDays > 0) {
    const trimCutoff = nowMs - rollbackTrimDays * DAY_MS;
    const idleGroups = await env.DB.prepare(
      `SELECT g.id FROM groups g
       WHERE g.world_revision > 0
         AND g.world_updated_at IS NOT NULL
         AND g.world_updated_at <= ?
         AND (g.host_lease_expires_at IS NULL OR g.host_lease_expires_at <= ?)
         AND (SELECT COUNT(*) FROM world_snapshots ws WHERE ws.group_id = g.id) > 1`,
    )
      .bind(trimCutoff, nowMs)
      .all<{ id: string }>();

    for (const g of idleGroups.results) {
      const oldSnaps = await env.DB.prepare(
        `SELECT revision, r2_key FROM world_snapshots
         WHERE group_id = ?
         ORDER BY revision DESC
         LIMIT -1 OFFSET 1`,
      )
        .bind(g.id)
        .all<{ revision: number; r2_key: string }>();

      if (oldSnaps.results.length > 0) {
        const maxOldRev = oldSnaps.results[0]!.revision;
        await Promise.allSettled(oldSnaps.results.map((s) => env.BUCKET.delete(s.r2_key)));
        await env.DB.prepare(
          "DELETE FROM world_snapshots WHERE group_id = ? AND revision <= ?",
        )
          .bind(g.id, maxOldRev)
          .run();
        trimmedRollbackSnapshots += oldSnaps.results.length;
      }
    }
  }

  // Garbage-collect unreferenced custom .tmod blobs older than the grace window
  let deletedOrphanCustomMods = 0;
  const candidateMods = await env.DB.prepare(
    "SELECT sha256, r2_key FROM custom_mods WHERE created_at <= ?",
  )
    .bind(nowMs - ORPHAN_CUSTOM_MOD_GRACE_MS)
    .all<{ sha256: string; r2_key: string }>();

  if (candidateMods.results.length > 0) {
    const manifests = await env.DB.prepare(
      "SELECT mod_manifest_json FROM groups WHERE mod_manifest_json IS NOT NULL",
    ).all<{ mod_manifest_json: string }>();

    const referenced = new Set<string>();
    for (const row of manifests.results) {
      try {
        const parsed = JSON.parse(row.mod_manifest_json) as Partial<ModManifest>;
        if (Array.isArray(parsed.customMods)) {
          for (const mod of parsed.customMods) {
            if (typeof mod?.sha256 === "string") referenced.add(mod.sha256.toLowerCase());
          }
        }
      } catch {
        // Ignore malformed manifest JSON
      }
    }

    const orphans = candidateMods.results.filter((m) => !referenced.has(m.sha256.toLowerCase()));
    if (orphans.length > 0) {
      await Promise.allSettled(orphans.map((m) => env.BUCKET.delete(m.r2_key)));
      for (const m of orphans) {
        await env.DB.prepare("DELETE FROM custom_mods WHERE sha256 = ?").bind(m.sha256).run();
      }
      deletedOrphanCustomMods = orphans.length;
    }
  }

  return {
    expiredGroups,
    deletedSnapshots,
    trimmedRollbackSnapshots,
    deletedOrphanCustomMods,
    deletedRefreshTokens,
    deletedOAuthRecords,
  };
}
