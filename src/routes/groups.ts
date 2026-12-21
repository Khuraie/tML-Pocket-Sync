import { Hono } from "hono";
import { generateInviteCode } from "../lib/crypto";
import { formatGroupSummary, getGroupWithHost, getMembership, type GroupRow } from "../lib/groups";
import { isNonEmptyString, normalizeOptionalString } from "../lib/validation";
import { authMiddleware } from "../middleware/auth";
import { getConfig, type AppEnv } from "../types";

export const groupRoutes = new Hono<AppEnv>();
groupRoutes.use("*", authMiddleware);

async function purgeGroupWorldBlobs(db: D1Database, bucket: R2Bucket, groupId: string) {
  const snaps = await db
    .prepare("SELECT r2_key FROM world_snapshots WHERE group_id = ?")
    .bind(groupId)
    .all<{ r2_key: string }>();
  if (snaps.results.length > 0) {
    await Promise.allSettled(snaps.results.map((s) => bucket.delete(s.r2_key)));
  }
}

groupRoutes.get("/", async (c) => {
  const user = c.get("user");
  const now = c.get("now")();
  const rows = await c.env.DB.prepare(
    `SELECT g.*, gm.role AS member_role, hu.username AS host_username
     FROM group_members gm
     JOIN groups g ON g.id = gm.group_id
     LEFT JOIN users hu ON hu.id = g.host_user_id
     WHERE gm.user_id = ?
     ORDER BY g.created_at DESC`,
  )
    .bind(user.id)
    .all<GroupRow & { member_role: string }>();

  const cfg = getConfig(c.env);
  return c.json({
    groups: rows.results.map((row) => formatGroupSummary(row, row.member_role, now, cfg)),
  });
});

groupRoutes.post("/", async (c) => {
  const user = c.get("user");
  const now = c.get("now")();
  const body = await c.req.json().catch(() => null);

  if (!isNonEmptyString(body?.name, 64)) {
    return c.json({ error: "Group name must be 1-64 characters" }, 400);
  }
  const { maxGroupsPerUser } = getConfig(c.env);
  const owned = await c.env.DB.prepare("SELECT COUNT(*) AS count FROM groups WHERE owner_id = ?")
    .bind(user.id)
    .first<{ count: number }>();
  if ((owned?.count ?? 0) >= maxGroupsPerUser) {
    return c.json({ error: `You can own at most ${maxGroupsPerUser} groups` }, 403);
  }
  const software =
    body?.software === "terraria" || body?.software === "tmodloader"
      ? body.software
      : "tmodloader";
  const softwareVersion = normalizeOptionalString(body?.softwareVersion, 64);
  const worldName = normalizeOptionalString(body?.worldName, 100);

  const id = crypto.randomUUID();
  const inviteCode = generateInviteCode(8);
  const name = body.name.trim();

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO groups (
         id, name, invite_code, owner_id, software, software_version, world_name, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(id, name, inviteCode, user.id, software, softwareVersion, worldName, now),
    c.env.DB.prepare(
      "INSERT INTO group_members (group_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)",
    ).bind(id, user.id, now),
  ]);

  const group = await getGroupWithHost(c.env.DB, id);
  return c.json({ group: formatGroupSummary(group!, "owner", now, getConfig(c.env)) }, 201);
});

groupRoutes.post("/join", async (c) => {
  const user = c.get("user");
  const now = c.get("now")();
  const body = await c.req.json().catch(() => null);
  const inviteCode =
    typeof body?.inviteCode === "string" ? body.inviteCode.trim().toUpperCase() : "";

  if (!inviteCode) {
    return c.json({ error: "inviteCode is required" }, 400);
  }

  const group = await c.env.DB.prepare(
    `SELECT g.*, hu.username AS host_username
     FROM groups g
     LEFT JOIN users hu ON hu.id = g.host_user_id
     WHERE g.invite_code = ?`,
  )
    .bind(inviteCode)
    .first<GroupRow>();

  if (!group) {
    return c.json({ error: "Invalid invite code" }, 404);
  }

  const cfg = getConfig(c.env);
  const existing = await getMembership(c.env.DB, group.id, user.id);
  if (existing) {
    return c.json({ group: formatGroupSummary(group, existing.role, now, cfg), alreadyMember: true });
  }

  await c.env.DB.prepare(
    "INSERT INTO group_members (group_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)",
  )
    .bind(group.id, user.id, now)
    .run();

  return c.json({ group: formatGroupSummary(group, "member", now, cfg), alreadyMember: false }, 201);
});

groupRoutes.get("/:id", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) {
    return c.json({ error: "Group not found" }, 404);
  }

  const now = c.get("now")();
  const [group, members] = await Promise.all([
    getGroupWithHost(c.env.DB, groupId),
    c.env.DB.prepare(
      `SELECT u.id, u.username, gm.role, gm.joined_at
       FROM group_members gm
       JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = ?
       ORDER BY gm.joined_at ASC`,
    )
      .bind(groupId)
      .all<{ id: string; username: string; role: string; joined_at: number }>(),
  ]);

  if (!group) {
    return c.json({ error: "Group not found" }, 404);
  }

  return c.json({
    group: {
      ...formatGroupSummary(group, membership.role, now, getConfig(c.env)),
      modManifest: group.mod_manifest_json ? JSON.parse(group.mod_manifest_json) : null,
      members: members.results.map((m) => ({
        id: m.id,
        username: m.username,
        role: m.role,
        joinedAt: m.joined_at,
      })),
    },
  });
});

groupRoutes.post("/:id/invite/rotate", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);
  if (membership.role !== "owner") return c.json({ error: "Only the group owner can rotate invites" }, 403);

  const inviteCode = generateInviteCode(8);
  await c.env.DB.prepare("UPDATE groups SET invite_code = ? WHERE id = ?")
    .bind(inviteCode, groupId)
    .run();

  return c.json({ inviteCode });
});

groupRoutes.post("/:id/leave", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);

  // Release host lease if leaving user currently holds it
  await c.env.DB.prepare(
    `UPDATE groups
     SET host_user_id = NULL, host_lease_token = NULL, host_lease_expires_at = NULL,
         host_address = NULL, host_started_at = NULL
     WHERE id = ? AND host_user_id = ?`,
  )
    .bind(groupId, user.id)
    .run();

  if (membership.role === "owner") {
    const nextOwner = await c.env.DB.prepare(
      `SELECT user_id FROM group_members
       WHERE group_id = ? AND user_id != ?
       ORDER BY joined_at ASC LIMIT 1`,
    )
      .bind(groupId, user.id)
      .first<{ user_id: string }>();

    if (!nextOwner) {
      await purgeGroupWorldBlobs(c.env.DB, c.env.BUCKET, groupId);
      await c.env.DB.prepare("DELETE FROM groups WHERE id = ?").bind(groupId).run();
      return c.json({ ok: true, groupDeleted: true });
    }

    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM group_members WHERE group_id = ? AND user_id = ?").bind(
        groupId,
        user.id,
      ),
      c.env.DB.prepare("UPDATE group_members SET role = 'owner' WHERE group_id = ? AND user_id = ?").bind(
        groupId,
        nextOwner.user_id,
      ),
      c.env.DB.prepare("UPDATE groups SET owner_id = ? WHERE id = ?").bind(nextOwner.user_id, groupId),
    ]);
    return c.json({ ok: true, newOwnerId: nextOwner.user_id });
  }

  await c.env.DB.prepare("DELETE FROM group_members WHERE group_id = ? AND user_id = ?")
    .bind(groupId, user.id)
    .run();
  return c.json({ ok: true });
});

groupRoutes.delete("/:id/members/:userId", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const targetUserId = c.req.param("userId");

  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);
  if (membership.role !== "owner") return c.json({ error: "Only the group owner can remove members" }, 403);
  if (targetUserId === user.id) return c.json({ error: "Use /leave to leave the group" }, 400);

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE groups
       SET host_user_id = NULL, host_lease_token = NULL, host_lease_expires_at = NULL,
           host_address = NULL, host_started_at = NULL
       WHERE id = ? AND host_user_id = ?`,
    ).bind(groupId, targetUserId),
    c.env.DB.prepare("DELETE FROM group_members WHERE group_id = ? AND user_id = ?").bind(
      groupId,
      targetUserId,
    ),
  ]);

  return c.json({ ok: true });
});

groupRoutes.delete("/:id", async (c) => {
  const user = c.get("user");
  const groupId = c.req.param("id");
  const membership = await getMembership(c.env.DB, groupId, user.id);
  if (!membership) return c.json({ error: "Group not found" }, 404);
  if (membership.role !== "owner") return c.json({ error: "Only the group owner can delete the group" }, 403);

  await purgeGroupWorldBlobs(c.env.DB, c.env.BUCKET, groupId);
  await c.env.DB.prepare("DELETE FROM groups WHERE id = ?").bind(groupId).run();
  return c.json({ ok: true });
});
