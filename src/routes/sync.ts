import { Hono } from "hono";
import { formatWorldExpiry, getGroupWithHost, getMembership } from "../lib/groups";
import {
  normalizeOptionalString,
  SAFE_TMOD_NAME_RE,
  SHA256_RE,
  validateModManifest,
} from "../lib/validation";
import { authMiddleware } from "../middleware/auth";
import { getConfig, type AppEnv, type ModManifest } from "../types";

export const syncRoutes = new Hono<AppEnv>();
syncRoutes.use("*", authMiddleware);

function hasActiveLease(
  group: { host_user_id: string | null; host_lease_token: string | null; host_lease_expires_at: number | null },
  userId: string,
  leaseToken: string | undefined,
  nowMs: number,
): boolean {
  return (
    Boolean(leaseToken) &&
    group.host_user_id === userId &&
    group.host_lease_token === leaseToken &&
    group.host_lease_expires_at !== null &&
    group.host_lease_expires_at > nowMs
  );
}

async function getTotalStoredBytes(db: D1Database): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COALESCE((SELECT SUM(size_bytes) FROM world_snapshots), 0)
            + COALESCE((SELECT SUM(size_bytes) FROM custom_mods), 0) AS total`,
    )
    .first<{ total: number }>();
  return Number(row?.total ?? 0);
}

async function getUserStoredBytes(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COALESCE((
         SELECT SUM(ws.size_bytes)
         FROM world_snapshots ws
         JOIN groups g ON g.id = ws.group_id
         WHERE g.owner_id = ?
       ), 0)
       + COALESCE((SELECT SUM(size_bytes) FROM custom_mods WHERE uploaded_by = ?), 0) AS total`,
    )
    .bind(userId, userId)
    .first<{ total: number }>();
  return Number(row?.total ?? 0);
}

async function getReclaimableSnapshotBytes(
  db: D1Database,
  groupId: string,
  maxSnapshotsPerGroup: number,
): Promise<number> {
  const offset = Math.max(0, maxSnapshotsPerGroup - 1);
  const row = await db
    .prepare(
      `SELECT COALESCE(SUM(size_bytes), 0) AS reclaimable
       FROM (
         SELECT size_bytes FROM world_snapshots
         WHERE group_id = ?
         ORDER BY revision DESC
         LIMIT -1 OFFSET ?
       )`,
    )
    .bind(groupId, offset)
    .first<{ reclaimable: number }>();
  return Number(row?.reclaimable ?? 0);
}

// shortcut: streams uploads through the Worker (Cloudflare Free plan 100 MiB body limit); switch to R2 presigned S3 URLs if worlds or custom mods ever exceed 100 MiB.
syncRoutes.put("/:id/world", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const leaseToken = c.req.header("X-Host-Lease")?.trim();
  const sha256 = c.req.header("X-World-Sha256")?.trim().toLowerCase() ?? "";
  const baseRevHeader = c.req.header("X-Base-Revision")?.trim();
  const worldName = normalizeOptionalString(c.req.header("X-World-Name"), 100);

  if (!SHA256_RE.test(sha256)) {
    return c.json({ error: "X-World-Sha256 must be a 64-char lowercase hex SHA-256" }, 400);
  }
  const baseRevision = baseRevHeader !== undefined ? Number(baseRevHeader) : NaN;
  if (!Number.isInteger(baseRevision) || baseRevision < 0) {
    return c.json({ error: "X-Base-Revision must be a non-negative integer" }, 400);
  }

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const now = c.get("now")();
  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  if (!hasActiveLease(group, user.id, leaseToken, now)) {
    return c.json({ error: "Active host lease is required to upload world state" }, 403);
  }

  if (group.world_revision !== baseRevision) {
    return c.json(
      {
        error: "Stale world revision; pull latest world before uploading",
        currentRevision: group.world_revision,
        currentSha256: group.world_sha256,
      },
      409,
    );
  }

  if (group.world_sha256 === sha256 && group.world_revision > 0) {
    return c.json({
      unchanged: true,
      revision: group.world_revision,
      sha256,
      sizeBytes: group.world_size_bytes,
    });
  }

  const {
    maxUploadBytes,
    maxSnapshotsPerGroup,
    maxUserStorageBytes,
    maxTotalStorageBytes,
    minWorldSyncIntervalSeconds,
  } = getConfig(c.env);

  if (minWorldSyncIntervalSeconds > 0 && group.world_revision > 0) {
    const lastSnap = await c.env.DB.prepare(
      "SELECT MAX(created_at) AS last_at FROM world_snapshots WHERE group_id = ?",
    )
      .bind(groupId)
      .first<{ last_at: number | null }>();
    const lastAt = lastSnap?.last_at ?? group.world_updated_at;
    if (lastAt !== null) {
      const elapsedMs = now - lastAt;
      const minMs = minWorldSyncIntervalSeconds * 1000;
      if (elapsedMs < minMs) {
        const retryAfter = Math.max(1, Math.ceil((minMs - elapsedMs) / 1000));
        c.header("Retry-After", String(retryAfter));
        return c.json(
          { error: `Sync cooldown active; retry in ${retryAfter}s`, retryAfterSeconds: retryAfter },
          429,
        );
      }
    }
  }

  const declaredLen = Number(c.req.header("Content-Length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxUploadBytes) {
    return c.json({ error: `Upload exceeds max size of ${maxUploadBytes} bytes` }, 413);
  }
  const [currentStoredBytes, currentOwnerBytes, reclaimableBytes] = await Promise.all([
    getTotalStoredBytes(c.env.DB),
    getUserStoredBytes(c.env.DB, group.owner_id),
    getReclaimableSnapshotBytes(c.env.DB, groupId, maxSnapshotsPerGroup),
  ]);
  const projectedGlobalBase = Math.max(0, currentStoredBytes - reclaimableBytes);
  const projectedOwnerBase = Math.max(0, currentOwnerBytes - reclaimableBytes);
  if (
    projectedGlobalBase >= maxTotalStorageBytes ||
    (Number.isFinite(declaredLen) && declaredLen > 0 && projectedGlobalBase + declaredLen > maxTotalStorageBytes)
  ) {
    return c.json({ error: "Server storage quota reached (free-tier cap)" }, 507);
  }
  if (
    projectedOwnerBase >= maxUserStorageBytes ||
    (Number.isFinite(declaredLen) && declaredLen > 0 && projectedOwnerBase + declaredLen > maxUserStorageBytes)
  ) {
    return c.json({ error: "Account storage quota reached for group owner" }, 507);
  }

  const body = c.req.raw.body;
  if (!body) {
    return c.json({ error: "Request body is required" }, 400);
  }

  const nextRevision = group.world_revision + 1;
  const r2Key = `worlds/${groupId}/rev-${nextRevision}-${sha256.slice(0, 12)}.zst`;
  const contentType = c.req.header("Content-Type") || "application/zstd";

  let stored: R2Object | null;
  try {
    stored = await c.env.BUCKET.put(r2Key, body, {
      sha256,
      httpMetadata: { contentType },
      customMetadata: { groupId, revision: String(nextRevision), uploadedBy: user.id },
    });
  } catch {
    return c.json({ error: "Uploaded payload SHA-256 mismatch or upload failed" }, 400);
  }

  if (!stored || stored.size === 0) {
    if (stored) await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Uploaded payload cannot be empty" }, 400);
  }

  if (stored.size > maxUploadBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: `Upload exceeds max size of ${maxUploadBytes} bytes` }, 413);
  }
  if (projectedGlobalBase + stored.size > maxTotalStorageBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Server storage quota reached (free-tier cap)" }, 507);
  }
  if (projectedOwnerBase + stored.size > maxUserStorageBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Account storage quota reached for group owner" }, 507);
  }

  // Re-verify lease and base revision atomically on commit
  const updated = await c.env.DB.prepare(
    `UPDATE groups
     SET world_revision = ?,
         world_sha256 = ?,
         world_size_bytes = ?,
         world_updated_at = ?,
         world_updated_by = ?,
         world_name = COALESCE(?, world_name)
     WHERE id = ?
       AND host_user_id = ?
       AND host_lease_token = ?
       AND host_lease_expires_at > ?
       AND world_revision = ?`,
  )
    .bind(
      nextRevision,
      sha256,
      stored.size,
      now,
      user.id,
      worldName,
      groupId,
      user.id,
      leaseToken!,
      now,
      baseRevision,
    )
    .run();

  if ((updated.meta?.changes ?? 0) === 0) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Host lease lost or revision changed during upload" }, 409);
  }

  await c.env.DB.prepare(
    `INSERT INTO world_snapshots (group_id, revision, r2_key, sha256, size_bytes, uploaded_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(groupId, nextRevision, r2Key, sha256, stored.size, user.id, now)
    .run();

  // Prune snapshots older than MAX_SNAPSHOTS_PER_GROUP
  const stale = await c.env.DB.prepare(
    `SELECT revision, r2_key FROM world_snapshots
     WHERE group_id = ?
     ORDER BY revision DESC
     LIMIT -1 OFFSET ?`,
  )
    .bind(groupId, maxSnapshotsPerGroup)
    .all<{ revision: number; r2_key: string }>();

  if (stale.results.length > 0) {
    const maxStaleRev = stale.results[0]!.revision;
    await Promise.allSettled(stale.results.map((s) => c.env.BUCKET.delete(s.r2_key)));
    await c.env.DB.prepare(
      "DELETE FROM world_snapshots WHERE group_id = ? AND revision <= ?",
    )
      .bind(groupId, maxStaleRev)
      .run();
  }

  return c.json(
    {
      unchanged: false,
      revision: nextRevision,
      sha256,
      sizeBytes: stored.size,
      updatedAt: now,
    },
    201,
  );
});

syncRoutes.get("/:id/world", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const revParam = c.req.query("revision");
  const snapshot =
    revParam !== undefined
      ? await c.env.DB.prepare(
          "SELECT revision, r2_key, sha256, size_bytes, created_at FROM world_snapshots WHERE group_id = ? AND revision = ?",
        )
          .bind(groupId, Number(revParam))
          .first<{ revision: number; r2_key: string; sha256: string; size_bytes: number; created_at: number }>()
      : await c.env.DB.prepare(
          `SELECT revision, r2_key, sha256, size_bytes, created_at
           FROM world_snapshots
           WHERE group_id = ?
           ORDER BY revision DESC LIMIT 1`,
        )
          .bind(groupId)
          .first<{ revision: number; r2_key: string; sha256: string; size_bytes: number; created_at: number }>();

  if (!snapshot) {
    return c.json({ error: "No world snapshot uploaded yet" }, 404);
  }

  const ifNoneMatch = c.req.header("If-None-Match")?.replace(/^W\//, "").replace(/^"|"$/g, "").toLowerCase();
  if (ifNoneMatch && ifNoneMatch === snapshot.sha256) {
    return new Response(null, {
      status: 304,
      headers: {
        ETag: `"${snapshot.sha256}"`,
        "X-World-Revision": String(snapshot.revision),
        "X-World-Sha256": snapshot.sha256,
      },
    });
  }

  const obj = await c.env.BUCKET.get(snapshot.r2_key);
  if (!obj) {
    return c.json({ error: "World snapshot blob missing in storage" }, 404);
  }

  return new Response(obj.body, {
    status: 200,
    headers: {
      "Content-Type": obj.httpMetadata?.contentType || "application/zstd",
      "Content-Length": String(obj.size),
      ETag: `"${snapshot.sha256}"`,
      "X-World-Revision": String(snapshot.revision),
      "X-World-Sha256": snapshot.sha256,
    },
  });
});

syncRoutes.post("/:id/world/keep-alive", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);
  if (group.world_revision <= 0) {
    return c.json({ error: "No world snapshot uploaded yet" }, 404);
  }

  const now = c.get("now")();
  await c.env.DB.prepare("UPDATE groups SET world_updated_at = ? WHERE id = ?")
    .bind(now, groupId)
    .run();

  const { expiresAt, expiryWarning } = formatWorldExpiry(
    { world_revision: group.world_revision, world_updated_at: now },
    now,
    getConfig(c.env),
  );
  return c.json({ ok: true, updatedAt: now, expiresAt, expiryWarning });
});

syncRoutes.get("/:id/world/snapshots", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const rows = await c.env.DB.prepare(
    `SELECT ws.revision, ws.sha256, ws.size_bytes, ws.created_at, u.username AS uploaded_by
     FROM world_snapshots ws
     LEFT JOIN users u ON u.id = ws.uploaded_by
     WHERE ws.group_id = ?
     ORDER BY ws.revision DESC`,
  )
    .bind(groupId)
    .all<{
      revision: number;
      sha256: string;
      size_bytes: number;
      created_at: number;
      uploaded_by: string | null;
    }>();

  return c.json({
    snapshots: rows.results.map((r) => ({
      revision: r.revision,
      sha256: r.sha256,
      sizeBytes: r.size_bytes,
      uploadedBy: r.uploaded_by,
      createdAt: r.created_at,
    })),
  });
});

syncRoutes.get("/:id/mods", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  return c.json({
    revision: group.mod_manifest_revision,
    software: group.software,
    softwareVersion: group.software_version,
    manifest: group.mod_manifest_json
      ? (JSON.parse(group.mod_manifest_json) as ModManifest)
      : { enabled: [], workshopIds: [], customMods: [] },
  });
});

syncRoutes.put("/:id/mods", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const leaseToken = c.req.header("X-Host-Lease")?.trim();
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const now = c.get("now")();
  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  const canEdit =
    membership.role === "owner" || hasActiveLease(group, user.id, leaseToken, now);
  if (!canEdit) {
    return c.json({ error: "Only the group owner or active host can update the mod manifest" }, 403);
  }

  const body = await c.req.json().catch(() => null);
  const validated = validateModManifest(body?.manifest ?? body);
  if (!validated.ok) {
    return c.json({ error: validated.error }, 400);
  }

  const software =
    body?.software === "terraria" || body?.software === "tmodloader"
      ? body.software
      : group.software;
  const softwareVersion =
    body && "softwareVersion" in body
      ? normalizeOptionalString(body.softwareVersion, 64)
      : group.software_version;

  const nextRevision = group.mod_manifest_revision + 1;
  await c.env.DB.prepare(
    `UPDATE groups
     SET mod_manifest_json = ?,
         mod_manifest_revision = ?,
         software = ?,
         software_version = ?
     WHERE id = ?`,
  )
    .bind(JSON.stringify(validated.manifest), nextRevision, software, softwareVersion, groupId)
    .run();

  return c.json({
    revision: nextRevision,
    software,
    softwareVersion,
    manifest: validated.manifest,
  });
});

syncRoutes.put("/:id/mods/custom/:sha256", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const sha256 = c.req.param("sha256").toLowerCase();
  const filename = c.req.header("X-Filename")?.trim() ?? "";
  const leaseToken = c.req.header("X-Host-Lease")?.trim();

  if (!SHA256_RE.test(sha256)) {
    return c.json({ error: "Invalid sha256" }, 400);
  }
  if (!SAFE_TMOD_NAME_RE.test(filename)) {
    return c.json({ error: "X-Filename must be a safe .tmod filename" }, 400);
  }

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const now = c.get("now")();
  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  const canEdit =
    membership.role === "owner" || hasActiveLease(group, user.id, leaseToken, now);
  if (!canEdit) {
    return c.json({ error: "Only the group owner or active host can upload custom mods" }, 403);
  }

  const existing = await c.env.DB.prepare(
    "SELECT sha256, filename, size_bytes FROM custom_mods WHERE sha256 = ?",
  )
    .bind(sha256)
    .first<{ sha256: string; filename: string; size_bytes: number }>();

  if (existing) {
    return c.json({ deduplicated: true, sha256: existing.sha256, sizeBytes: existing.size_bytes });
  }

  const { allowCustomModUploads, maxUploadBytes, maxUserStorageBytes, maxTotalStorageBytes } = getConfig(c.env);
  if (!allowCustomModUploads) {
    return c.json(
      { error: "Custom mod uploads are disabled on this sync server (use Steam Workshop mods)" },
      403,
    );
  }
  const declaredLen = Number(c.req.header("Content-Length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxUploadBytes) {
    return c.json({ error: `Custom mod exceeds max size of ${maxUploadBytes} bytes` }, 413);
  }
  const [currentStoredBytes, currentUserBytes] = await Promise.all([
    getTotalStoredBytes(c.env.DB),
    getUserStoredBytes(c.env.DB, user.id),
  ]);
  if (
    currentStoredBytes >= maxTotalStorageBytes ||
    (Number.isFinite(declaredLen) && declaredLen > 0 && currentStoredBytes + declaredLen > maxTotalStorageBytes)
  ) {
    return c.json({ error: "Server storage quota reached (free-tier cap)" }, 507);
  }
  if (
    currentUserBytes >= maxUserStorageBytes ||
    (Number.isFinite(declaredLen) && declaredLen > 0 && currentUserBytes + declaredLen > maxUserStorageBytes)
  ) {
    return c.json({ error: "Account storage quota reached" }, 507);
  }
  const body = c.req.raw.body;
  if (!body) return c.json({ error: "Request body is required" }, 400);

  const r2Key = `mods/custom/${sha256}.tmod`;
  let stored: R2Object | null;
  try {
    stored = await c.env.BUCKET.put(r2Key, body, {
      sha256,
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: { filename, uploadedBy: user.id },
    });
  } catch {
    return c.json({ error: "Custom mod SHA-256 mismatch or upload failed" }, 400);
  }

  if (!stored || stored.size === 0) {
    if (stored) await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Custom mod payload cannot be empty" }, 400);
  }
  if (stored.size > maxUploadBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: `Custom mod exceeds max size of ${maxUploadBytes} bytes` }, 413);
  }
  if (currentStoredBytes + stored.size > maxTotalStorageBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Server storage quota reached (free-tier cap)" }, 507);
  }
  if (currentUserBytes + stored.size > maxUserStorageBytes) {
    await c.env.BUCKET.delete(r2Key);
    return c.json({ error: "Account storage quota reached" }, 507);
  }

  await c.env.DB.prepare(
    `INSERT OR IGNORE INTO custom_mods (sha256, r2_key, filename, size_bytes, uploaded_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(sha256, r2Key, filename, stored.size, user.id, now)
    .run();

  return c.json({ deduplicated: false, sha256, filename, sizeBytes: stored.size }, 201);
});

syncRoutes.get("/:id/mods/custom/:sha256", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const sha256 = c.req.param("sha256").toLowerCase();

  if (!SHA256_RE.test(sha256)) return c.json({ error: "Invalid sha256" }, 400);

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  const manifest: ModManifest | null = group.mod_manifest_json
    ? JSON.parse(group.mod_manifest_json)
    : null;
  const entry = manifest?.customMods.find((m) => m.sha256 === sha256);
  if (!entry) {
    return c.json({ error: "Custom mod is not referenced by this group's manifest" }, 404);
  }

  const obj = await c.env.BUCKET.get(`mods/custom/${sha256}.tmod`);
  if (!obj) return c.json({ error: "Custom mod blob not found" }, 404);

  return new Response(obj.body, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(obj.size),
      ETag: `"${sha256}"`,
      "Content-Disposition": `attachment; filename="${entry.name}"`,
    },
  });
});
