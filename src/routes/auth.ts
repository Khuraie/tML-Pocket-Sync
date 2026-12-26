import { Hono } from "hono";
import { sign } from "hono/jwt";
import { hashPassword, randomToken, sha256Hex, verifyPassword } from "../lib/crypto";
import {
  buildDiscordAuthorizeUrl,
  checkDiscordGuildMembership,
  discordSnowflakeCreatedAtMs,
  exchangeDiscordOAuthCode,
  fetchDiscordUser,
  renderOAuthResultHtml,
  sanitizeDiscordUsername,
} from "../lib/discord";
import { USERNAME_RE } from "../lib/validation";
import { authMiddleware, requireJwtSecret } from "../middleware/auth";
import { getConfig, type AppEnv } from "../types";

const ACCESS_TTL_SECONDS = 3600; // 1 hour
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const OAUTH_LOGIN_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DAY_MS = 24 * 60 * 60 * 1000;

export const authRoutes = new Hono<AppEnv>();

function htmlResponse(html: string, status: number): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
    },
  });
}

async function issueTokens(
  env: AppEnv["Bindings"],
  user: { id: string; username: string },
  nowMs: number,
) {
  const secret = requireJwtSecret(env.JWT_SECRET);
  const nowSec = Math.floor(nowMs / 1000);
  const accessToken = await sign(
    { sub: user.id, username: user.username, iat: nowSec, exp: nowSec + ACCESS_TTL_SECONDS },
    secret,
    "HS256",
  );
  const refreshToken = randomToken(32);
  const refreshHash = await sha256Hex(refreshToken);

  await env.DB.prepare(
    "INSERT INTO refresh_tokens (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
  )
    .bind(refreshHash, user.id, nowMs + REFRESH_TTL_MS, nowMs)
    .run();

  return { accessToken, expiresIn: ACCESS_TTL_SECONDS, refreshToken };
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

authRoutes.get("/config", (c) => {
  const cfg = getConfig(c.env);
  return c.json({
    discordEnabled: cfg.discordEnabled,
    passwordRegisterEnabled: cfg.passwordRegisterEnabled,
    passwordLoginEnabled: cfg.passwordLoginEnabled,
    requireGuild: Boolean(cfg.discordRequiredGuildId),
    guildInviteUrl: cfg.discordGuildInviteUrl,
    minDiscordAccountAgeDays: cfg.discordMinAccountAgeDays,
    limits: {
      maxUploadBytes: cfg.maxUploadBytes,
      maxUserStorageBytes: cfg.maxUserStorageBytes,
      maxGroupsPerUser: cfg.maxGroupsPerUser,
      allowCustomModUploads: cfg.allowCustomModUploads,
    },
  });
});

authRoutes.post("/register", async (c) => {
  const cfg = getConfig(c.env);
  if (!cfg.passwordRegisterEnabled) {
    return c.json(
      {
        error: cfg.discordEnabled
          ? "Password registration is disabled on this server. Sign in with Discord instead."
          : "Password registration is disabled on this server.",
      },
      403,
    );
  }

  const body = await c.req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";

  if (!USERNAME_RE.test(username)) {
    return c.json({ error: "Username must be 3-32 characters (letters, numbers, _, ., -)" }, 400);
  }
  if (password.length < 8 || password.length > 128) {
    return c.json({ error: "Password must be 8-128 characters" }, 400);
  }

  const existing = await c.env.DB.prepare("SELECT id FROM users WHERE username = ?")
    .bind(username)
    .first<{ id: string }>();
  if (existing) {
    return c.json({ error: "Username is already taken" }, 409);
  }

  const now = c.get("now")();
  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);

  try {
    await c.env.DB.prepare(
      "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
    )
      .bind(id, username, passwordHash, now)
      .run();
  } catch {
    return c.json({ error: "Username is already taken" }, 409);
  }

  const tokens = await issueTokens(c.env, { id, username }, now);
  return c.json(
    { user: { id, username, discordLinked: false, discordUsername: null }, ...tokens },
    201,
  );
});

authRoutes.post("/login", async (c) => {
  const cfg = getConfig(c.env);
  if (!cfg.passwordLoginEnabled) {
    return c.json(
      { error: "Password sign-in is disabled on this server. Sign in with Discord instead." },
      403,
    );
  }

  const body = await c.req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";

  if (!username || !password) {
    return c.json({ error: "Username and password are required" }, 400);
  }

  const user = await c.env.DB.prepare(
    `SELECT id, username, password_hash, discord_id, discord_username, banned_at, ban_reason
     FROM users WHERE username = ?`,
  )
    .bind(username)
    .first<{
      id: string;
      username: string;
      password_hash: string;
      discord_id: string | null;
      discord_username: string | null;
      banned_at: number | null;
      ban_reason: string | null;
    }>();

  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return c.json({ error: "Invalid username or password" }, 401);
  }
  if (user.banned_at !== null) {
    return c.json(
      { error: user.ban_reason ? `Account is suspended: ${user.ban_reason}` : "Account is suspended" },
      403,
    );
  }

  const now = c.get("now")();
  const tokens = await issueTokens(c.env, { id: user.id, username: user.username }, now);
  return c.json({
    user: {
      id: user.id,
      username: user.username,
      discordLinked: Boolean(user.discord_id),
      discordUsername: user.discord_username,
    },
    ...tokens,
  });
});

authRoutes.get("/discord/start", async (c) => {
  const cfg = getConfig(c.env);
  if (!cfg.discordEnabled) {
    return c.json({ error: "Discord sign-in is not enabled on this server" }, 404);
  }

  const rawClient = (c.req.query("client") ?? "web").trim().toLowerCase();
  const client =
    rawClient === "android" || rawClient === "ios" || rawClient === "desktop" ? rawClient : "web";

  let redirectUri: string | null = null;
  if (client === "desktop") {
    const rawPort = c.req.query("port")?.trim();
    if (rawPort) {
      if (!/^\d{4,5}$/.test(rawPort)) {
        return c.json({ error: "Invalid desktop loopback port" }, 400);
      }
      const port = Number(rawPort);
      if (port < 1024 || port > 65535) {
        return c.json({ error: "Desktop loopback port must be between 1024 and 65535" }, 400);
      }
      redirectUri = `http://127.0.0.1:${port}/callback`;
    }
  }

  const now = c.get("now")();
  const state = randomToken(24);
  await c.env.DB.prepare(
    "INSERT INTO oauth_states (state, client, redirect_uri, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
  )
    .bind(state, client, redirectUri, now + OAUTH_STATE_TTL_MS, now)
    .run();

  const callbackUrl = new URL("/auth/discord/callback", c.req.url).toString();
  const authorizeUrl = buildDiscordAuthorizeUrl({
    clientId: cfg.discordClientId,
    redirectUri: callbackUrl,
    state,
    requireGuild: Boolean(cfg.discordRequiredGuildId),
  });

  return c.redirect(authorizeUrl, 302);
});

authRoutes.get("/discord/callback", async (c) => {
  const cfg = getConfig(c.env);
  if (!cfg.discordEnabled) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Discord Sign-In Unavailable",
        message: "Discord authentication is not configured on this sync server.",
      }),
      404,
    );
  }

  const oauthError = c.req.query("error");
  if (oauthError) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Sign-In Cancelled",
        message: "Discord sign-in was cancelled or denied. You can close this tab and try again.",
      }),
      400,
    );
  }

  const code = c.req.query("code")?.trim() ?? "";
  const state = c.req.query("state")?.trim() ?? "";
  if (!code || !state) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Invalid Callback",
        message: "Missing Discord OAuth code or state. Please start sign-in from the app again.",
      }),
      400,
    );
  }

  const now = c.get("now")();
  const stateRow = await c.env.DB.prepare(
    "SELECT state, client, redirect_uri, expires_at FROM oauth_states WHERE state = ?",
  )
    .bind(state)
    .first<{ state: string; client: string; redirect_uri: string | null; expires_at: number }>();

  if (!stateRow) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Expired Sign-In Session",
        message: "This sign-in link has already been used or expired. Return to the app and try again.",
      }),
      400,
    );
  }

  const consumed = await c.env.DB.prepare("DELETE FROM oauth_states WHERE state = ?").bind(state).run();
  if ((consumed.meta?.changes ?? 0) === 0 || stateRow.expires_at <= now) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Expired Sign-In Session",
        message: "This sign-in session expired before completion. Return to the app and try again.",
      }),
      400,
    );
  }

  const fetchFn = c.get("fetchFn");
  const callbackUrl = new URL("/auth/discord/callback", c.req.url).toString();
  let discordAccessToken: string;
  let discordUser: { id: string; username: string; globalName: string | null };
  try {
    const tokenRes = await exchangeDiscordOAuthCode(fetchFn, {
      clientId: cfg.discordClientId,
      clientSecret: cfg.discordClientSecret,
      code,
      redirectUri: callbackUrl,
    });
    discordAccessToken = tokenRes.accessToken;
    discordUser = await fetchDiscordUser(fetchFn, discordAccessToken);
  } catch (err) {
    console.error("Discord OAuth error:", err);
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Discord Verification Failed",
        message: "Could not verify your Discord account right now. Please try again in a moment.",
      }),
      502,
    );
  }

  // Layer 1 check 1: Discord ID ban list
  const bannedDiscord = await c.env.DB.prepare(
    "SELECT reason FROM banned_discord_ids WHERE discord_id = ?",
  )
    .bind(discordUser.id)
    .first<{ reason: string | null }>();
  if (bannedDiscord) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Account Suspended",
        message: bannedDiscord.reason
          ? `This Discord account is suspended from this sync server: ${bannedDiscord.reason}`
          : "This Discord account is suspended from this sync server.",
      }),
      403,
    );
  }

  // Layer 1 check 2: Discord account age from snowflake timestamp (defeats fresh VPN burner accounts)
  const createdAtMs = discordSnowflakeCreatedAtMs(discordUser.id);
  if (createdAtMs === null) {
    return htmlResponse(
      renderOAuthResultHtml({
        ok: false,
        title: "Invalid Discord Account",
        message: "Could not verify Discord account creation date.",
      }),
      400,
    );
  }
  if (cfg.discordMinAccountAgeDays > 0) {
    const minAgeMs = cfg.discordMinAccountAgeDays * DAY_MS;
    const ageMs = now - createdAtMs;
    if (ageMs < minAgeMs) {
      const ageDays = Math.max(0, Math.floor(ageMs / DAY_MS));
      return htmlResponse(
        renderOAuthResultHtml({
          ok: false,
          title: "Discord Account Too New",
          message: `To prevent spam and storage abuse, Discord accounts must be at least ${cfg.discordMinAccountAgeDays} days old to use this sync server (your account is ${ageDays} day(s) old).`,
        }),
        403,
      );
    }
  }

  // Layer 1 check 3: Optional required Discord server membership
  if (cfg.discordRequiredGuildId) {
    let inGuild = false;
    try {
      inGuild = await checkDiscordGuildMembership(fetchFn, discordAccessToken, cfg.discordRequiredGuildId);
    } catch (err) {
      console.error("Discord guild check error:", err);
      return htmlResponse(
        renderOAuthResultHtml({
          ok: false,
          title: "Server Check Failed",
          message: "Could not verify Discord server membership right now. Please try again.",
        }),
        502,
      );
    }
    if (!inGuild) {
      return htmlResponse(
        renderOAuthResultHtml({
          ok: false,
          title: "Discord Server Membership Required",
          message: "Join the community Discord server first, then return to the app and tap Sign in with Discord again.",
          actionLinkUrl: cfg.discordGuildInviteUrl ?? undefined,
          actionLinkLabel: "Join Discord Server",
        }),
        403,
      );
    }
  }

  // Find or create account bound 1:1 to discord_id
  let userRow = await c.env.DB.prepare(
    "SELECT id, username, banned_at, ban_reason FROM users WHERE discord_id = ?",
  )
    .bind(discordUser.id)
    .first<{ id: string; username: string; banned_at: number | null; ban_reason: string | null }>();

  if (userRow) {
    if (userRow.banned_at !== null) {
      return htmlResponse(
        renderOAuthResultHtml({
          ok: false,
          title: "Account Suspended",
          message: userRow.ban_reason
            ? `Your account is suspended: ${userRow.ban_reason}`
            : "Your account is suspended from this sync server.",
        }),
        403,
      );
    }
    await c.env.DB.prepare("UPDATE users SET discord_username = ? WHERE id = ?")
      .bind(discordUser.username, userRow.id)
      .run();
  } else {
    const baseName = sanitizeDiscordUsername(discordUser.username, discordUser.id);
    const id = crypto.randomUUID();
    const candidates = [
      baseName,
      `${baseName.slice(0, 26)}_${discordUser.id.slice(-4)}`,
      `${baseName.slice(0, 23)}_${randomToken(4).replace(/[^A-Za-z0-9]/g, "").slice(0, 6) || "sync"}`,
    ];

    let createdUsername: string | null = null;
    for (const candidate of candidates) {
      try {
        await c.env.DB.prepare(
          `INSERT INTO users (id, username, password_hash, discord_id, discord_username, created_at)
           VALUES (?, ?, 'discord_oauth_only', ?, ?, ?)`,
        )
          .bind(id, candidate, discordUser.id, discordUser.username, now)
          .run();
        createdUsername = candidate;
        break;
      } catch {
        // Unique username or concurrent discord_id race; check if discord_id now exists
        const raced = await c.env.DB.prepare(
          "SELECT id, username, banned_at, ban_reason FROM users WHERE discord_id = ?",
        )
          .bind(discordUser.id)
          .first<{ id: string; username: string; banned_at: number | null; ban_reason: string | null }>();
        if (raced) {
          userRow = raced;
          break;
        }
      }
    }

    if (!userRow) {
      if (!createdUsername) {
        return htmlResponse(
          renderOAuthResultHtml({
            ok: false,
            title: "Account Creation Failed",
            message: "Could not allocate a username for your account. Please try again.",
          }),
          500,
        );
      }
      userRow = { id, username: createdUsername, banned_at: null, ban_reason: null };
    }
  }

  // Issue single-use short-lived exchange code so tokens never sit in URLs or browser history
  const loginCode = randomToken(24);
  const codeHash = await sha256Hex(loginCode);
  await c.env.DB.prepare(
    "INSERT INTO oauth_login_codes (code_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
  )
    .bind(codeHash, userRow.id, now + OAUTH_LOGIN_CODE_TTL_MS, now)
    .run();

  if (stateRow.client === "desktop" && stateRow.redirect_uri) {
    return c.redirect(`${stateRow.redirect_uri}?code=${encodeURIComponent(loginCode)}`, 302);
  }

  const deepLinkUrl =
    stateRow.client === "android" || stateRow.client === "ios"
      ? `tmlhoster://auth/callback?code=${encodeURIComponent(loginCode)}`
      : undefined;

  return htmlResponse(
    renderOAuthResultHtml({
      ok: true,
      title: `Signed in as @${userRow.username}`,
      message: deepLinkUrl
        ? "Returning to tML Pocket Hoster now. If the app doesn't open automatically, tap the button below or copy the code."
        : "Copy this one-time sign-in code and paste it into tML Pocket Hoster.",
      loginCode,
      deepLinkUrl,
    }),
    200,
  );
});

authRoutes.post("/discord/exchange", async (c) => {
  const body = await c.req.json().catch(() => null);
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!code) {
    return c.json({ error: "code is required" }, 400);
  }

  const now = c.get("now")();
  const codeHash = await sha256Hex(code);
  const row = await c.env.DB.prepare(
    `SELECT lc.user_id, lc.expires_at, u.username, u.discord_id, u.discord_username, u.banned_at, u.ban_reason
     FROM oauth_login_codes lc
     JOIN users u ON u.id = lc.user_id
     WHERE lc.code_hash = ?`,
  )
    .bind(codeHash)
    .first<{
      user_id: string;
      expires_at: number;
      username: string;
      discord_id: string | null;
      discord_username: string | null;
      banned_at: number | null;
      ban_reason: string | null;
    }>();

  if (!row) {
    return c.json({ error: "Invalid or expired sign-in code" }, 401);
  }

  const del = await c.env.DB.prepare("DELETE FROM oauth_login_codes WHERE code_hash = ?")
    .bind(codeHash)
    .run();
  if ((del.meta?.changes ?? 0) === 0 || row.expires_at <= now) {
    return c.json({ error: "Invalid or expired sign-in code" }, 401);
  }

  if (row.banned_at !== null) {
    return c.json(
      { error: row.ban_reason ? `Account is suspended: ${row.ban_reason}` : "Account is suspended" },
      403,
    );
  }

  const tokens = await issueTokens(c.env, { id: row.user_id, username: row.username }, now);
  return c.json({
    user: {
      id: row.user_id,
      username: row.username,
      discordLinked: Boolean(row.discord_id),
      discordUsername: row.discord_username,
    },
    ...tokens,
  });
});

authRoutes.post("/refresh", async (c) => {
  const body = await c.req.json().catch(() => null);
  const refreshToken = typeof body?.refreshToken === "string" ? body.refreshToken.trim() : "";
  if (!refreshToken) {
    return c.json({ error: "refreshToken is required" }, 400);
  }

  const now = c.get("now")();
  const hash = await sha256Hex(refreshToken);

  const row = await c.env.DB.prepare(
    `SELECT rt.user_id, rt.expires_at, u.username, u.discord_id, u.discord_username, u.banned_at
     FROM refresh_tokens rt
     JOIN users u ON u.id = rt.user_id
     WHERE rt.token_hash = ?`,
  )
    .bind(hash)
    .first<{
      user_id: string;
      expires_at: number;
      username: string;
      discord_id: string | null;
      discord_username: string | null;
      banned_at: number | null;
    }>();

  if (!row || row.expires_at <= now) {
    if (row) {
      await c.env.DB.prepare("DELETE FROM refresh_tokens WHERE token_hash = ?").bind(hash).run();
    }
    return c.json({ error: "Invalid or expired refresh token" }, 401);
  }

  // Rotate token (consume old token first so replay fails)
  const del = await c.env.DB.prepare("DELETE FROM refresh_tokens WHERE token_hash = ?")
    .bind(hash)
    .run();
  if ((del.meta?.changes ?? 0) === 0) {
    return c.json({ error: "Refresh token already used" }, 401);
  }

  if (row.banned_at !== null) {
    return c.json({ error: "Account is suspended" }, 403);
  }

  const tokens = await issueTokens(c.env, { id: row.user_id, username: row.username }, now);
  return c.json({
    user: {
      id: row.user_id,
      username: row.username,
      discordLinked: Boolean(row.discord_id),
      discordUsername: row.discord_username,
    },
    ...tokens,
  });
});

authRoutes.post("/logout", async (c) => {
  const body = await c.req.json().catch(() => null);
  const refreshToken = typeof body?.refreshToken === "string" ? body.refreshToken.trim() : "";
  if (refreshToken) {
    const hash = await sha256Hex(refreshToken);
    await c.env.DB.prepare("DELETE FROM refresh_tokens WHERE token_hash = ?").bind(hash).run();
  }
  return c.json({ ok: true });
});

authRoutes.get("/me", authMiddleware, async (c) => {
  const user = c.get("user");
  const cfg = getConfig(c.env);
  const [profile, usedBytes] = await Promise.all([
    c.env.DB.prepare("SELECT discord_id, discord_username FROM users WHERE id = ?")
      .bind(user.id)
      .first<{ discord_id: string | null; discord_username: string | null }>(),
    getUserStoredBytes(c.env.DB, user.id),
  ]);
  return c.json({
    user: {
      id: user.id,
      username: user.username,
      discordLinked: Boolean(profile?.discord_id),
      discordUsername: profile?.discord_username ?? null,
    },
    storage: {
      usedBytes,
      maxBytes: cfg.maxUserStorageBytes,
    },
  });
});
