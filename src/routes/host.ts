import { Hono } from "hono";
import { randomToken } from "../lib/crypto";
import { formatHostStatus, getGroupWithHost, getMembership } from "../lib/groups";
import { normalizeOptionalString } from "../lib/validation";
import { authMiddleware } from "../middleware/auth";
import { getConfig, type AppEnv } from "../types";

export const hostRoutes = new Hono<AppEnv>();
hostRoutes.use("*", authMiddleware);

hostRoutes.post("/:id/host/claim", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const body = await c.req.json().catch(() => ({}));
  const address = normalizeOptionalString(body?.address, 128);
  const now = c.get("now")();
  const { leaseTtlSeconds } = getConfig(c.env);
  const expiresAt = now + leaseTtlSeconds * 1000;
  const leaseToken = randomToken(24);

  // Atomic lock: succeeds only if unhosted, expired, or same user reclaiming.
  const result = await c.env.DB.prepare(
    `UPDATE groups
     SET host_user_id = ?,
         host_lease_token = ?,
         host_lease_expires_at = ?,
         host_address = ?,
         host_started_at = CASE
           WHEN host_user_id = ? AND host_lease_expires_at > ? THEN host_started_at
           ELSE ?
         END
     WHERE id = ?
       AND (host_user_id IS NULL OR host_lease_expires_at <= ? OR host_user_id = ?)`,
  )
    .bind(
      user.id,
      leaseToken,
      expiresAt,
      address,
      user.id,
      now,
      now,
      groupId,
      now,
      user.id,
    )
    .run();

  const group = await getGroupWithHost(c.env.DB, groupId);
  if (!group) return c.json({ error: "Group not found" }, 404);

  if ((result.meta?.changes ?? 0) === 0) {
    return c.json(
      {
        error: "Group is currently being hosted by another member",
        host: formatHostStatus(group, now),
      },
      409,
    );
  }

  return c.json({
    leaseToken,
    leaseExpiresAt: expiresAt,
    leaseTtlSeconds,
    host: formatHostStatus(group, now),
    worldRevision: group.world_revision,
    worldSha256: group.world_sha256,
    modManifestRevision: group.mod_manifest_revision,
  });
});

hostRoutes.post("/:id/host/heartbeat", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const leaseToken = c.req.header("X-Host-Lease")?.trim();
  if (!leaseToken) return c.json({ error: "Missing X-Host-Lease header" }, 400);

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const body = await c.req.json().catch(() => ({}));
  const hasAddressField = body && typeof body === "object" && "address" in body;
  const address = hasAddressField ? normalizeOptionalString(body.address, 128) : undefined;

  const now = c.get("now")();
  const { leaseTtlSeconds } = getConfig(c.env);
  const expiresAt = now + leaseTtlSeconds * 1000;

  const result = hasAddressField
    ? await c.env.DB.prepare(
        `UPDATE groups
         SET host_lease_expires_at = ?, host_address = ?
         WHERE id = ? AND host_user_id = ? AND host_lease_token = ? AND host_lease_expires_at > ?`,
      )
        .bind(expiresAt, address ?? null, groupId, user.id, leaseToken, now)
        .run()
    : await c.env.DB.prepare(
        `UPDATE groups
         SET host_lease_expires_at = ?
         WHERE id = ? AND host_user_id = ? AND host_lease_token = ? AND host_lease_expires_at > ?`,
      )
        .bind(expiresAt, groupId, user.id, leaseToken, now)
        .run();

  if ((result.meta?.changes ?? 0) === 0) {
    return c.json({ error: "Host lease expired or superseded" }, 409);
  }

  return c.json({ leaseExpiresAt: expiresAt, leaseTtlSeconds });
});

hostRoutes.post("/:id/host/release", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const leaseToken = c.req.header("X-Host-Lease")?.trim();
  if (!leaseToken) return c.json({ error: "Missing X-Host-Lease header" }, 400);

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  const result = await c.env.DB.prepare(
    `UPDATE groups
     SET host_user_id = NULL, host_lease_token = NULL, host_lease_expires_at = NULL,
         host_address = NULL, host_started_at = NULL
     WHERE id = ? AND host_user_id = ? AND host_lease_token = ?`,
  )
    .bind(groupId, user.id, leaseToken)
    .run();

  return c.json({ ok: true, released: (result.meta?.changes ?? 0) > 0 });
});
