import { describe, expect, it } from "vitest";
import { purgeExpiredData } from "../src/lib/cleanup";
import { sha256Hex } from "../src/lib/crypto";
import { createTestContext } from "./helpers";

async function registerUser(
  req: ReturnType<typeof createTestContext>["req"],
  username: string,
  password = "supersecret123",
) {
  const res = await req("/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  expect(res.status).toBe(201);
  return (await res.json()) as {
    user: { id: string; username: string };
    accessToken: string;
    refreshToken: string;
  };
}

describe("tML-Pocket-Sync API", () => {
  it("handles auth registration, case-insensitive uniqueness, login, refresh rotation, and logout", async () => {
    const { req } = createTestContext();

    const gurt = await registerUser(req, "Gurt");
    expect(gurt.user.username).toBe("Gurt");

    // Case-insensitive duplicate blocked
    const dup = await req("/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "gurt", password: "anotherpassword" }),
    });
    expect(dup.status).toBe(409);

    // Wrong password rejected
    const badLogin = await req("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "Gurt", password: "wrongpassword" }),
    });
    expect(badLogin.status).toBe(401);

    // /auth/me works
    const me = await req("/auth/me", {
      headers: { Authorization: `Bearer ${gurt.accessToken}` },
    });
    expect(me.status).toBe(200);
    expect(((await me.json()) as { user: { id: string } }).user.id).toBe(gurt.user.id);

    // Refresh rotates token and invalidates old one
    const refRes = await req("/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: gurt.refreshToken }),
    });
    expect(refRes.status).toBe(200);
    const rotated = (await refRes.json()) as { accessToken: string; refreshToken: string };
    expect(rotated.refreshToken).not.toBe(gurt.refreshToken);

    const replay = await req("/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: gurt.refreshToken }),
    });
    expect(replay.status).toBe(401);

    // Logout revokes active refresh token
    await req("/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotated.refreshToken }),
    });
    const afterLogout = await req("/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotated.refreshToken }),
    });
    expect(afterLogout.status).toBe(401);
  });

  it("enforces single-host lease, live FRP address updates, expiry failover, and clean release", async () => {
    const { req, advanceMs } = createTestContext();
    const alice = await registerUser(req, "Alice");
    const bob = await registerUser(req, "Bob");
    const outsider = await registerUser(req, "Outsider");

    // Alice creates a group, Bob joins
    const createRes = await req("/groups", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "Calamity Boys", software: "tmodloader", worldName: "GurtWorld" }),
    });
    expect(createRes.status).toBe(201);
    const { group } = (await createRes.json()) as { group: { id: string; inviteCode: string } };

    const joinRes = await req("/groups/join", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bob.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ inviteCode: group.inviteCode.toLowerCase() }),
    });
    expect(joinRes.status).toBe(201);

    // Outsider cannot see group
    const outsiderRes = await req(`/groups/${group.id}`, {
      headers: { Authorization: `Bearer ${outsider.accessToken}` },
    });
    expect(outsiderRes.status).toBe(404);

    // Alice claims host lease
    const claimA = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ address: "frp.tmlp.net:27777" }),
    });
    expect(claimA.status).toBe(200);
    const leaseA = (await claimA.json()) as { leaseToken: string };

    // Bob cannot host while Alice's lease is active -> gets 409 + Alice's live FRP address
    const claimB = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: { Authorization: `Bearer ${bob.accessToken}` },
    });
    expect(claimB.status).toBe(409);
    const conflict = (await claimB.json()) as { host: { active: boolean; username: string; address: string } };
    expect(conflict.host.active).toBe(true);
    expect(conflict.host.username).toBe("Alice");
    expect(conflict.host.address).toBe("frp.tmlp.net:27777");

    // Alice heartbeats at 50s and updates FRP port
    advanceMs(50_000);
    const hb = await req(`/groups/${group.id}/host/heartbeat`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseA.leaseToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ address: "frp.tmlp.net:28888" }),
    });
    expect(hb.status).toBe(200);

    // Alice's phone dies -> 91s pass with no heartbeat -> Bob can take over seamlessly
    advanceMs(91_000);
    const deadHb = await req(`/groups/${group.id}/host/heartbeat`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseA.leaseToken,
      },
    });
    expect(deadHb.status).toBe(409);

    const claimB2 = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bob.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ address: "frp.tmlp.net:29999" }),
    });
    expect(claimB2.status).toBe(200);
    const leaseB = (await claimB2.json()) as { leaseToken: string };

    // Bob releases cleanly -> group shows unhosted immediately
    const rel = await req(`/groups/${group.id}/host/release`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bob.accessToken}`,
        "X-Host-Lease": leaseB.leaseToken,
      },
    });
    expect(rel.status).toBe(200);

    const detail = await req(`/groups/${group.id}`, {
      headers: { Authorization: `Bearer ${alice.accessToken}` },
    });
    const detailJson = (await detail.json()) as { group: { host: { active: boolean } } };
    expect(detailJson.group.host.active).toBe(false);
  });

  it("syncs world snapshots with SHA-256 verification, optimistic concurrency, 304 cache, and pruning", async () => {
    const { req, store } = createTestContext({ MAX_SNAPSHOTS_PER_GROUP: "2" });
    const alice = await registerUser(req, "Alice");
    const bob = await registerUser(req, "Bob");

    const createRes = await req("/groups", {
      method: "POST",
      headers: { Authorization: `Bearer ${alice.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "World Sync Test" }),
    });
    const { group } = (await createRes.json()) as { group: { id: string; inviteCode: string } };
    await req("/groups/join", {
      method: "POST",
      headers: { Authorization: `Bearer ${bob.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ inviteCode: group.inviteCode }),
    });

    const claimRes = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: { Authorization: `Bearer ${alice.accessToken}` },
    });
    const { leaseToken } = (await claimRes.json()) as { leaseToken: string };

    const payload1 = new TextEncoder().encode("zstd-world-rev-1");
    const hash1 = await sha256Hex(payload1);

    // Non-host Bob cannot upload
    const forbidden = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${bob.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": hash1,
        "X-Base-Revision": "0",
      },
      body: payload1,
    });
    expect(forbidden.status).toBe(403);

    // Mismatched SHA-256 rejected
    const badHash = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": "0".repeat(64),
        "X-Base-Revision": "0",
      },
      body: payload1,
    });
    expect(badHash.status).toBe(400);

    // Valid upload rev 1
    const up1 = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": hash1,
        "X-Base-Revision": "0",
        "X-World-Name": "BossRush",
      },
      body: payload1,
    });
    expect(up1.status).toBe(201);

    // Re-uploading identical hash is a no-op
    const dupUp = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": hash1,
        "X-Base-Revision": "1",
      },
      body: payload1,
    });
    expect(dupUp.status).toBe(200);
    expect(((await dupUp.json()) as { unchanged: boolean }).unchanged).toBe(true);

    // Stale base revision rejected
    const payload2 = new TextEncoder().encode("zstd-world-rev-2");
    const hash2 = await sha256Hex(payload2);
    const stale = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${alice.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": hash2,
        "X-Base-Revision": "0",
      },
      body: payload2,
    });
    expect(stale.status).toBe(409);

    // Upload rev 2 and rev 3 -> rev 1 should be pruned (MAX_SNAPSHOTS_PER_GROUP=2)
    expect(
      (
        await req(`/groups/${group.id}/world`, {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${alice.accessToken}`,
            "X-Host-Lease": leaseToken,
            "X-World-Sha256": hash2,
            "X-Base-Revision": "1",
          },
          body: payload2,
        })
      ).status,
    ).toBe(201);

    const payload3 = new TextEncoder().encode("zstd-world-rev-3");
    const hash3 = await sha256Hex(payload3);
    expect(
      (
        await req(`/groups/${group.id}/world`, {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${alice.accessToken}`,
            "X-Host-Lease": leaseToken,
            "X-World-Sha256": hash3,
            "X-Base-Revision": "2",
          },
          body: payload3,
        })
      ).status,
    ).toBe(201);

    const snapsRes = await req(`/groups/${group.id}/world/snapshots`, {
      headers: { Authorization: `Bearer ${bob.accessToken}` },
    });
    const snaps = (await snapsRes.json()) as { snapshots: Array<{ revision: number }> };
    expect(snaps.snapshots.map((s) => s.revision)).toEqual([3, 2]);
    expect(store.size).toBe(2);

    // Bob downloads latest world and gets 304 when sending matching ETag
    const dl = await req(`/groups/${group.id}/world`, {
      headers: { Authorization: `Bearer ${bob.accessToken}` },
    });
    expect(dl.status).toBe(200);
    expect(dl.headers.get("X-World-Revision")).toBe("3");
    expect(await dl.text()).toBe("zstd-world-rev-3");

    const cached = await req(`/groups/${group.id}/world`, {
      headers: {
        Authorization: `Bearer ${bob.accessToken}`,
        "If-None-Match": `"${hash3}"`,
      },
    });
    expect(cached.status).toBe(304);
  });

  it("syncs Workshop mod manifests and deduplicates custom .tmod downloads per group", async () => {
    const { req } = createTestContext();
    const owner = await registerUser(req, "Owner");
    const member = await registerUser(req, "Member");

    const createRes = await req("/groups", {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Modded Run" }),
    });
    const { group } = (await createRes.json()) as { group: { id: string; inviteCode: string } };
    await req("/groups/join", {
      method: "POST",
      headers: { Authorization: `Bearer ${member.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ inviteCode: group.inviteCode }),
    });

    const modBytes = new TextEncoder().encode("fake-tmod-binary-contents");
    const modHash = await sha256Hex(modBytes);

    // Non-host member cannot update manifest
    const denied = await req(`/groups/${group.id}/mods`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${member.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: ["CalamityMod"], workshopIds: ["2824688072"], customMods: [] }),
    });
    expect(denied.status).toBe(403);

    // Owner uploads custom .tmod (deduplicates on second upload)
    const up1 = await req(`/groups/${group.id}/mods/custom/${modHash}`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${owner.accessToken}`,
        "X-Filename": "PrivateTweaks.tmod",
      },
      body: modBytes,
    });
    expect(up1.status).toBe(201);

    const up2 = await req(`/groups/${group.id}/mods/custom/${modHash}`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${owner.accessToken}`,
        "X-Filename": "PrivateTweaks.tmod",
      },
      body: modBytes,
    });
    expect(up2.status).toBe(200);
    expect(((await up2.json()) as { deduplicated: boolean }).deduplicated).toBe(true);

    // Before manifest references the custom mod, member gets 404
    const beforeManifest = await req(`/groups/${group.id}/mods/custom/${modHash}`, {
      headers: { Authorization: `Bearer ${member.accessToken}` },
    });
    expect(beforeManifest.status).toBe(404);

    // Owner saves manifest with Workshop ID + custom mod
    const saveManifest = await req(`/groups/${group.id}/mods`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${owner.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        softwareVersion: "v2024.11.3.1",
        manifest: {
          enabled: ["CalamityMod", "PrivateTweaks"],
          workshopIds: ["2824688072"],
          customMods: [{ name: "PrivateTweaks.tmod", sha256: modHash, sizeBytes: modBytes.byteLength }],
        },
      }),
    });
    expect(saveManifest.status).toBe(200);

    // Member can now fetch manifest and download the custom .tmod
    const dlMod = await req(`/groups/${group.id}/mods/custom/${modHash}`, {
      headers: { Authorization: `Bearer ${member.accessToken}` },
    });
    expect(dlMod.status).toBe(200);
    expect(await dlMod.text()).toBe("fake-tmod-binary-contents");
  });

  it("enforces free-tier safety caps (total R2 storage, sync cooldown, and max groups per user)", async () => {
    const { req, store, advanceMs } = createTestContext({
      MAX_TOTAL_STORAGE_BYTES: "1024",
      MAX_GROUPS_PER_USER: "1",
      MIN_WORLD_SYNC_INTERVAL_SECONDS: "30",
    });
    const user = await registerUser(req, "CapTester");

    // 1st group succeeds, 2nd group blocked by MAX_GROUPS_PER_USER=1
    const g1 = await req("/groups", {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Group 1" }),
    });
    expect(g1.status).toBe(201);
    const { group } = (await g1.json()) as { group: { id: string } };

    const g2 = await req("/groups", {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Group 2" }),
    });
    expect(g2.status).toBe(403);

    const claim = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}` },
    });
    const { leaseToken } = (await claim.json()) as { leaseToken: string };

    // Upload 600 bytes -> succeeds
    const p1 = new Uint8Array(600).fill(1);
    const h1 = await sha256Hex(p1);
    const u1 = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${user.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": h1,
        "X-Base-Revision": "0",
      },
      body: p1,
    });
    expect(u1.status).toBe(201);

    // Immediate second upload blocked by 30s sync cooldown
    const p2 = new Uint8Array(600).fill(2);
    const h2 = await sha256Hex(p2);
    const tooFast = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${user.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": h2,
        "X-Base-Revision": "1",
      },
      body: p2,
    });
    expect(tooFast.status).toBe(429);
    expect(Number(tooFast.headers.get("Retry-After"))).toBeGreaterThan(0);

    // After cooldown, 600 + 600 = 1200 > 1024 byte total cap -> rejected with 507 and blob deleted
    advanceMs(31_000);
    const overCap = await req(`/groups/${group.id}/world`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${user.accessToken}`,
        "X-Host-Lease": leaseToken,
        "X-World-Sha256": h2,
        "X-Base-Revision": "1",
      },
      body: p2,
    });
    expect(overCap.status).toBe(507);
    expect(store.size).toBe(1);
  });

  it("warns 7 days before 30-day world expiry, supports keep-alive, and purges expired inactive worlds", async () => {
    const DAY_MS = 24 * 60 * 60 * 1000;
    const { req, env, store, now, advanceMs } = createTestContext();
    const user = await registerUser(req, "ExpiryUser");

    const createRes = await req("/groups", {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Seasonal Run" }),
    });
    const { group } = (await createRes.json()) as { group: { id: string } };

    const claimRes = await req(`/groups/${group.id}/host/claim`, {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}` },
    });
    const { leaseToken } = (await claimRes.json()) as { leaseToken: string };

    const payload = new TextEncoder().encode("world-for-expiry-test");
    const hash = await sha256Hex(payload);
    expect(
      (
        await req(`/groups/${group.id}/world`, {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${user.accessToken}`,
            "X-Host-Lease": leaseToken,
            "X-World-Sha256": hash,
            "X-Base-Revision": "0",
          },
          body: payload,
        })
      ).status,
    ).toBe(201);

    await req(`/groups/${group.id}/host/release`, {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}`, "X-Host-Lease": leaseToken },
    });

    // At day 10: no warning yet
    advanceMs(10 * DAY_MS);
    const day10 = (await (
      await req(`/groups/${group.id}`, { headers: { Authorization: `Bearer ${user.accessToken}` } })
    ).json()) as { group: { world: { expiryWarning: unknown } } };
    expect(day10.group.world.expiryWarning).toBeNull();

    // At day 25 (5 days left): warning appears in group payload
    advanceMs(15 * DAY_MS);
    const day25 = (await (
      await req(`/groups/${group.id}`, { headers: { Authorization: `Bearer ${user.accessToken}` } })
    ).json()) as { group: { world: { expiryWarning: { daysRemaining: number; message: string } | null } } };
    expect(day25.group.world.expiryWarning?.daysRemaining).toBe(5);
    expect(day25.group.world.expiryWarning?.message).toContain("5 day(s)");

    // Keep-alive resets timer and clears warning
    const ka = await req(`/groups/${group.id}/world/keep-alive`, {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}` },
    });
    expect(ka.status).toBe(200);
    expect(((await ka.json()) as { expiryWarning: unknown }).expiryWarning).toBeNull();

    // Cron at +29 days does NOT delete
    advanceMs(29 * DAY_MS);
    const beforeCutoff = await purgeExpiredData(env, now());
    expect(beforeCutoff.expiredGroups).toBe(0);
    expect(store.size).toBe(1);

    // Cron past 30 days deletes R2 snapshot and resets world revision while keeping group intact
    advanceMs(2 * DAY_MS);
    const afterCutoff = await purgeExpiredData(env, now());
    expect(afterCutoff.expiredGroups).toBe(1);
    expect(afterCutoff.deletedSnapshots).toBe(1);
    expect(store.size).toBe(0);

    const afterGroup = (await (
      await req(`/groups/${group.id}`, { headers: { Authorization: `Bearer ${user.accessToken}` } })
    ).json()) as { group: { name: string; world: { revision: number; expiryWarning: unknown } } };
    expect(afterGroup.group.name).toBe("Seasonal Run");
    expect(afterGroup.group.world.revision).toBe(0);
    expect(afterGroup.group.world.expiryWarning).toBeNull();
  });
});
