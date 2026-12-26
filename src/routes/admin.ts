import { Hono } from "hono";
import { constantTimeEqualString } from "../lib/crypto";
import { normalizeOptionalString } from "../lib/validation";
import { getConfig, type AppEnv, type ModManifest } from "../types";

export const adminRoutes = new Hono<AppEnv>();

adminRoutes.use("*", async (c, next) => {
  const secret = c.env.ADMIN_SECRET?.trim();
  if (!secret || secret.length < 16) {
    return c.json({ error: "Admin API is not configured" }, 503);
  }
  const header = c.req.header("Authorization");
  if (!header?.startsWith("Bearer ")) {
    return c.json({ error: "Missing admin Authorization header" }, 401);
  }
  const token = header.slice(7).trim();
  if (!constantTimeEqualString(token, secret)) {
    return c.json({ error: "Invalid admin token" }, 401);
  }
  await next();
});

adminRoutes.get("/stats", async (c) => {
  const cfg = getConfig(c.env);
  const [totals, counts, topOwners] = await Promise.all([
    c.env.DB.prepare(
      `SELECT COALESCE((SELECT SUM(size_bytes) FROM world_snapshots), 0) AS world_bytes,
              COALESCE((SELECT SUM(size_bytes) FROM custom_mods), 0) AS custom_mod_bytes`,
    ).first<{ world_bytes: number; custom_mod_bytes: number }>(),
    c.env.DB.prepare(
      `SELECT (SELECT COUNT(*) FROM users) AS users,
              (SELECT COUNT(*) FROM users WHERE banned_at IS NOT NULL) AS banned_users,
              (SELECT COUNT(*) FROM banned_discord_ids) AS banned_discord_ids,
              (SELECT COUNT(*) FROM groups) AS groups,
              (SELECT COUNT(*) FROM world_snapshots) AS snapshots,
              (SELECT COUNT(*) FROM custom_mods) AS custom_mods`,
    ).first<{
      users: number;
      banned_users: number;
      banned_discord_ids: number;
      groups: number;
      snapshots: number;
      custom_mods: number;
    }>(),
    c.env.DB.prepare(
      `SELECT u.id, u.username, u.discord_id,
              COALESCE((
                SELECT SUM(ws.size_bytes)
                FROM world_snapshots ws
                JOIN groups g ON g.id = ws.group_id
                WHERE g.owner_id = u.id
              ), 0) + COALESCE((
                SELECT SUM(cm.size_bytes)
                FROM custom_mods cm
                WHERE cm.uploaded_by = u.id
              ), 0) AS used_bytes
       FROM users u
       ORDER BY used_bytes DESC
       LIMIT 10`,
    ).all<{ id: string; username: string; discord_id: string | null; used_bytes: number }>(),
  ]);

  const worldBytes = Number(totals?.world_bytes ?? 0);
  const customModBytes = Number(totals?.custom_mod_bytes ?? 0);
  const totalBytes = worldBytes + customModBytes;

  return c.json({
    storage: {
      worldBytes,
      customModBytes,
      totalBytes,
      maxTotalStorageBytes: cfg.maxTotalStorageBytes,
      maxUserStorageBytes: cfg.maxUserStorageBytes,
      usedPercent: Number(((totalBytes / cfg.maxTotalStorageBytes) * 100).toFixed(2)),
    },
    counts: {
      users: Number(counts?.users ?? 0),
      bannedUsers: Number(counts?.banned_users ?? 0),
      bannedDiscordIds: Number(counts?.banned_discord_ids ?? 0),
      groups: Number(counts?.groups ?? 0),
      snapshots: Number(counts?.snapshots ?? 0),
      customMods: Number(counts?.custom_mods ?? 0),
    },
    topAccounts: topOwners.results
      .filter((r) => Number(r.used_bytes) > 0)
      .map((r) => ({
        userId: r.id,
        username: r.username,
        discordId: r.discord_id,
        usedBytes: Number(r.used_bytes),
      })),
  });
});

adminRoutes.post("/ban", async (c) => {
  const body = await c.req.json().catch(() => null);
  const userIdInput = normalizeOptionalString(body?.userId, 64);
  const usernameInput = normalizeOptionalString(body?.username, 64);
  const discordIdInput = normalizeOptionalString(body?.discordId, 32);
  const reason = normalizeOptionalString(body?.reason, 200) ?? "Banned by administrator";
  const deleteOwnedGroups = body?.deleteOwnedGroups !== false;

  if (!userIdInput && !usernameInput && !discordIdInput) {
    return c.json({ error: "Provide at least one of userId, username, or discordId" }, 400);
  }

  let user: { id: string; username: string; discord_id: string | null } | null = null;
  if (userIdInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE id = ?")
      .bind(userIdInput)
      .first();
  } else if (discordIdInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE discord_id = ?")
      .bind(discordIdInput)
      .first();
  } else if (usernameInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE username = ?")
      .bind(usernameInput)
      .first();
  }

  const now = c.get("now")();
  const targetDiscordId = user?.discord_id ?? discordIdInput;

  if (!user && !targetDiscordId) {
    return c.json({ error: "User not found" }, 404);
  }

  if (targetDiscordId) {
    await c.env.DB.prepare(
      `INSERT INTO banned_discord_ids (discord_id, reason, banned_at)
       VALUES (?, ?, ?)
       ON CONFLICT(discord_id) DO UPDATE SET reason = excluded.reason, banned_at = excluded.banned_at`,
    )
      .bind(targetDiscordId, reason, now)
      .run();
  }

  let deletedGroups = 0;
  let deletedSnapshots = 0;
  let deletedCustomMods = 0;
  let reclaimedBytes = 0;

  if (user) {
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE users SET banned_at = ?, ban_reason = ? WHERE id = ?").bind(
        now,
        reason,
        user.id,
      ),
      c.env.DB.prepare("DELETE FROM refresh_tokens WHERE user_id = ?").bind(user.id),
      c.env.DB.prepare("DELETE FROM oauth_login_codes WHERE user_id = ?").bind(user.id),
      c.env.DB.prepare(
        `UPDATE groups
         SET host_user_id = NULL, host_lease_token = NULL, host_lease_expires_at = NULL,
             host_address = NULL, host_started_at = NULL
         WHERE host_user_id = ?`,
      ).bind(user.id),
    ]);

    if (deleteOwnedGroups) {
      const ownedGroups = await c.env.DB.prepare("SELECT id FROM groups WHERE owner_id = ?")
        .bind(user.id)
        .all<{ id: string }>();

      for (const g of ownedGroups.results) {
        const snaps = await c.env.DB.prepare(
          "SELECT r2_key, size_bytes FROM world_snapshots WHERE group_id = ?",
        )
          .bind(g.id)
          .all<{ r2_key: string; size_bytes: number }>();

        if (snaps.results.length > 0) {
          await Promise.allSettled(snaps.results.map((s) => c.env.BUCKET.delete(s.r2_key)));
          deletedSnapshots += snaps.results.length;
          reclaimedBytes += snaps.results.reduce((sum, s) => sum + Number(s.size_bytes), 0);
        }

        await c.env.DB.prepare("DELETE FROM groups WHERE id = ?").bind(g.id).run();
        deletedGroups += 1;
      }

      // Remove custom mods uploaded by the banned user that are not referenced by remaining groups
      const userMods = await c.env.DB.prepare(
        "SELECT sha256, r2_key, size_bytes FROM custom_mods WHERE uploaded_by = ?",
      )
        .bind(user.id)
        .all<{ sha256: string; r2_key: string; size_bytes: number }>();

      if (userMods.results.length > 0) {
        const manifests = await c.env.DB.prepare(
          "SELECT mod_manifest_json FROM groups WHERE mod_manifest_json IS NOT NULL",
        ).all<{ mod_manifest_json: string }>();
        const referenced = new Set<string>();
        for (const row of manifests.results) {
          try {
            const parsed = JSON.parse(row.mod_manifest_json) as Partial<ModManifest>;
            if (Array.isArray(parsed.customMods)) {
              for (const m of parsed.customMods) {
                if (typeof m?.sha256 === "string") referenced.add(m.sha256.toLowerCase());
              }
            }
          } catch {
            // ignore
          }
        }
        const removable = userMods.results.filter((m) => !referenced.has(m.sha256.toLowerCase()));
        if (removable.length > 0) {
          await Promise.allSettled(removable.map((m) => c.env.BUCKET.delete(m.r2_key)));
          for (const m of removable) {
            await c.env.DB.prepare("DELETE FROM custom_mods WHERE sha256 = ?").bind(m.sha256).run();
            deletedCustomMods += 1;
            reclaimedBytes += Number(m.size_bytes);
          }
        }
      }
    }
  }

  return c.json({
    ok: true,
    userId: user?.id ?? null,
    username: user?.username ?? null,
    discordId: targetDiscordId ?? null,
    reason,
    deletedGroups,
    deletedSnapshots,
    deletedCustomMods,
    reclaimedBytes,
  });
});

adminRoutes.post("/unban", async (c) => {
  const body = await c.req.json().catch(() => null);
  const userIdInput = normalizeOptionalString(body?.userId, 64);
  const usernameInput = normalizeOptionalString(body?.username, 64);
  const discordIdInput = normalizeOptionalString(body?.discordId, 32);

  if (!userIdInput && !usernameInput && !discordIdInput) {
    return c.json({ error: "Provide at least one of userId, username, or discordId" }, 400);
  }

  let user: { id: string; username: string; discord_id: string | null } | null = null;
  if (userIdInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE id = ?")
      .bind(userIdInput)
      .first();
  } else if (discordIdInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE discord_id = ?")
      .bind(discordIdInput)
      .first();
  } else if (usernameInput) {
    user = await c.env.DB.prepare("SELECT id, username, discord_id FROM users WHERE username = ?")
      .bind(usernameInput)
      .first();
  }

  const targetDiscordId = user?.discord_id ?? discordIdInput;
  if (user) {
    await c.env.DB.prepare("UPDATE users SET banned_at = NULL, ban_reason = NULL WHERE id = ?")
      .bind(user.id)
      .run();
  }
  if (targetDiscordId) {
    await c.env.DB.prepare("DELETE FROM banned_discord_ids WHERE discord_id = ?")
      .bind(targetDiscordId)
      .run();
  }

  return c.json({
    ok: true,
    userId: user?.id ?? null,
    username: user?.username ?? null,
    discordId: targetDiscordId ?? null,
  });
});
