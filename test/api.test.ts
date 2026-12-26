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

  it("enforces Discord OAuth (snowflake age, optional guild, 1:1 account binding, desktop loopback, and code replay)", async () => {
    const DAY_MS = 24 * 60 * 60 * 1000;
    const DISCORD_EPOCH = 1420070400000n;
    const makeSnowflake = (createdAtMs: number, seq = 1n) =>
      String(((BigInt(createdAtMs) - DISCORD_EPOCH) << 22n) | seq);

    let mockDiscordUser = { id: "", username: "gurt_real", global_name: "Gurt" };
    let mockGuilds: Array<{ id: string }> = [{ id: "guild-tmlp" }];

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://discord.com/api/v10/oauth2/token") {
        return new Response(JSON.stringify({ access_token: "discord-access-tok" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "https://discord.com/api/v10/users/@me") {
        return new Response(JSON.stringify(mockDiscordUser), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "https://discord.com/api/v10/users/@me/guilds") {
        return new Response(JSON.stringify(mockGuilds), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    const { req, now } = createTestContext(
      {
        DISCORD_CLIENT_ID: "123456789012345678",
        DISCORD_CLIENT_SECRET: "discord-secret-xyz",
        DISCORD_MIN_ACCOUNT_AGE_DAYS: "14",
        DISCORD_REQUIRED_GUILD_ID: "guild-tmlp",
        DISCORD_GUILD_INVITE_URL: "https://discord.gg/tmlp",
      },
      { fetchFn: mockFetch },
    );

    // /auth/config advertises Discord enabled and password registration disabled
    const cfgRes = await req("/auth/config");
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as {
      discordEnabled: boolean;
      passwordRegisterEnabled: boolean;
      passwordLoginEnabled: boolean;
      requireGuild: boolean;
      minDiscordAccountAgeDays: number;
    };
    expect(cfg.discordEnabled).toBe(true);
    expect(cfg.passwordRegisterEnabled).toBe(false);
    expect(cfg.passwordLoginEnabled).toBe(true);
    expect(cfg.requireGuild).toBe(true);
    expect(cfg.minDiscordAccountAgeDays).toBe(14);

    // Password registration blocked when Discord OAuth is enabled
    const blockedReg = await req("/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "burner123", password: "supersecret123" }),
    });
    expect(blockedReg.status).toBe(403);

    const startAndGetState = async (query: string) => {
      const startRes = await req(`/auth/discord/start?${query}`);
      expect(startRes.status).toBe(302);
      const loc = new URL(startRes.headers.get("Location")!);
      expect(loc.origin).toBe("https://discord.com");
      expect(loc.searchParams.get("scope")).toBe("identify guilds");
      return loc.searchParams.get("state")!;
    };

    // 1. Fresh Discord account (2 days old) is rejected
    mockDiscordUser = { id: makeSnowflake(now() - 2 * DAY_MS, 1n), username: "fresh_vpn_alt", global_name: null };
    const stateYoung = await startAndGetState("client=android");
    const youngCb = await req(`/auth/discord/callback?code=dc1&state=${encodeURIComponent(stateYoung)}`);
    expect(youngCb.status).toBe(403);
    expect(await youngCb.text()).toContain("Discord Account Too New");

    // 2. Aged account NOT in required guild is rejected
    mockDiscordUser = { id: makeSnowflake(now() - 60 * DAY_MS, 2n), username: "outsider_dc", global_name: null };
    mockGuilds = [{ id: "other-guild" }];
    const stateNoGuild = await startAndGetState("client=android");
    const noGuildCb = await req(`/auth/discord/callback?code=dc2&state=${encodeURIComponent(stateNoGuild)}`);
    expect(noGuildCb.status).toBe(403);
    expect(await noGuildCb.text()).toContain("Discord Server Membership Required");

    // 3. Valid aged guild member succeeds -> Android deep link + one-time code exchange
    mockDiscordUser = { id: makeSnowflake(now() - 120 * DAY_MS, 3n), username: "gurt_real", global_name: "Gurt" };
    mockGuilds = [{ id: "guild-tmlp" }];
    const stateOk = await startAndGetState("client=android");
    const okCb = await req(`/auth/discord/callback?code=dc3&state=${encodeURIComponent(stateOk)}`);
    expect(okCb.status).toBe(200);
    const html = await okCb.text();
    const match = html.match(/tmlhoster:\/\/auth\/callback\?code=([^"&]+)/);
    expect(match).not.toBeNull();
    const loginCode = decodeURIComponent(match![1]!);

    const exch1 = await req("/auth/discord/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: loginCode }),
    });
    expect(exch1.status).toBe(200);
    const auth1 = (await exch1.json()) as {
      user: { id: string; username: string; discordLinked: boolean; discordUsername: string };
      accessToken: string;
      refreshToken: string;
    };
    expect(auth1.user.username).toBe("gurt_real");
    expect(auth1.user.discordLinked).toBe(true);
    expect(auth1.user.discordUsername).toBe("gurt_real");

    // Replaying one-time code fails
    const replay = await req("/auth/discord/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: loginCode }),
    });
    expect(replay.status).toBe(401);

    // 4. Desktop loopback redirects straight to 127.0.0.1:<port>/callback and maps to the SAME user ID
    const badPort = await req("/auth/discord/start?client=desktop&port=80");
    expect(badPort.status).toBe(400);

    const stateDesktop = await startAndGetState("client=desktop&port=45123");
    const desktopCb = await req(`/auth/discord/callback?code=dc4&state=${encodeURIComponent(stateDesktop)}`);
    expect(desktopCb.status).toBe(302);
    const desktopLoc = new URL(desktopCb.headers.get("Location")!);
    expect(desktopLoc.origin).toBe("http://127.0.0.1:45123");
    expect(desktopLoc.pathname).toBe("/callback");
    const desktopCode = desktopLoc.searchParams.get("code")!;

    const exch2 = await req("/auth/discord/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: desktopCode }),
    });
    expect(exch2.status).toBe(200);
    const auth2 = (await exch2.json()) as { user: { id: string } };
    expect(auth2.user.id).toBe(auth1.user.id);

    // 5. iOS client also receives the tmlhoster:// deep link + fallback code
    const stateIos = await startAndGetState("client=ios");
    const iosCb = await req(`/auth/discord/callback?code=dc5&state=${encodeURIComponent(stateIos)}`);
    expect(iosCb.status).toBe(200);
    expect(await iosCb.text()).toContain("tmlhoster://auth/callback?code=");
  });

  it("enforces per-account storage cap (accounting for snapshot pruning), Workshop-only mode, 7-day rollback trim, and admin ban nuke", async () => {
    const DAY_MS = 24 * 60 * 60 * 1000;
    const { req, env, store, now, advanceMs } = createTestContext({
      MAX_SNAPSHOTS_PER_GROUP: "2",
      MAX_USER_STORAGE_BYTES: "1200",
      ALLOW_CUSTOM_MOD_UPLOADS: "false",
      ROLLBACK_TRIM_DAYS: "7",
    });

    const user = await registerUser(req, "StorageTester");

    const createGroup = async (name: string) => {
      const r = await req("/groups", {
        method: "POST",
        headers: { Authorization: `Bearer ${user.accessToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name }),
      });
      expect(r.status).toBe(201);
      return ((await r.json()) as { group: { id: string } }).group.id;
    };

    const g1 = await createGroup("World One");
    const g2 = await createGroup("World Two");

    // Workshop-only mode blocks raw custom .tmod uploads
    const customBytes = new TextEncoder().encode("custom-mod-payload");
    const customHash = await sha256Hex(customBytes);
    const blockedCustom = await req(`/groups/${g1}/mods/custom/${customHash}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${user.accessToken}`, "X-Filename": "Hack.tmod" },
      body: customBytes,
    });
    expect(blockedCustom.status).toBe(403);

    // Upload 500B rev 1 and 500B rev 2 in g1 -> total 1000B <= 1200B
    const claim1 = (await (
      await req(`/groups/${g1}/host/claim`, {
        method: "POST",
        headers: { Authorization: `Bearer ${user.accessToken}` },
      })
    ).json()) as { leaseToken: string };

    const putWorld = async (groupId: string, lease: string, rev: number, fill: number, size = 500) => {
      const bytes = new Uint8Array(size).fill(fill);
      const hash = await sha256Hex(bytes);
      return req(`/groups/${groupId}/world`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${user.accessToken}`,
          "X-Host-Lease": lease,
          "X-World-Sha256": hash,
          "X-Base-Revision": String(rev),
        },
        body: bytes,
      });
    };

    expect((await putWorld(g1, claim1.leaseToken, 0, 1)).status).toBe(201);
    expect((await putWorld(g1, claim1.leaseToken, 1, 2)).status).toBe(201);

    // Rev 3 on g1 STILL succeeds because rev 1 (500B) is reclaimed on commit: 1000 - 500 + 500 = 1000 <= 1200
    expect((await putWorld(g1, claim1.leaseToken, 2, 3)).status).toBe(201);
    expect(store.size).toBe(2);

    // Uploading 500B to g2 fails with 507 because 1000 + 500 = 1500 > 1200 per-account cap
    const claim2 = (await (
      await req(`/groups/${g2}/host/claim`, {
        method: "POST",
        headers: { Authorization: `Bearer ${user.accessToken}` },
      })
    ).json()) as { leaseToken: string };
    expect((await putWorld(g2, claim2.leaseToken, 0, 4)).status).toBe(507);

    // Release lease and advance 8 days -> daily cron trims older rollback snapshot (keeps latest rev 3)
    await req(`/groups/${g1}/host/release`, {
      method: "POST",
      headers: { Authorization: `Bearer ${user.accessToken}`, "X-Host-Lease": claim1.leaseToken },
    });
    advanceMs(8 * DAY_MS);
    const trimResult = await purgeExpiredData(env, now());
    expect(trimResult.trimmedRollbackSnapshots).toBe(1);
    expect(store.size).toBe(1);

    // Admin stats reports current storage accurately and rejects bad secret
    const badAdmin = await req("/admin/stats", { headers: { Authorization: "Bearer wrong" } });
    expect(badAdmin.status).toBe(401);

    const statsRes = await req("/admin/stats", {
      headers: { Authorization: `Bearer ${env.ADMIN_SECRET}` },
    });
    expect(statsRes.status).toBe(200);
    const stats = (await statsRes.json()) as { storage: { totalBytes: number }; counts: { snapshots: number } };
    expect(stats.storage.totalBytes).toBe(500);
    expect(stats.counts.snapshots).toBe(1);

    // Admin ban nukes user's groups, deletes R2 blobs, and immediately blocks their active JWT & refresh token
    const banRes = await req("/admin/ban", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ username: "StorageTester", reason: "Storage spam" }),
    });
    expect(banRes.status).toBe(200);
    const banData = (await banRes.json()) as { deletedGroups: number; deletedSnapshots: number; reclaimedBytes: number };
    expect(banData.deletedGroups).toBe(2);
    expect(banData.deletedSnapshots).toBe(1);
    expect(banData.reclaimedBytes).toBe(500);
    expect(store.size).toBe(0);

    const meAfterBan = await req("/auth/me", {
      headers: { Authorization: `Bearer ${user.accessToken}` },
    });
    expect(meAfterBan.status).toBe(403);

    const refreshAfterBan = await req("/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: user.refreshToken }),
    });
    expect(refreshAfterBan.status).toBe(401); // refresh token was deleted on ban

    const loginAfterBan = await req("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "StorageTester", password: "supersecret123" }),
    });
    expect(loginAfterBan.status).toBe(403);
  });
});
