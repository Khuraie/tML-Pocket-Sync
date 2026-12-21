import { Hono } from "hono";
import { sign } from "hono/jwt";
import { hashPassword, randomToken, sha256Hex, verifyPassword } from "../lib/crypto";
import { USERNAME_RE } from "../lib/validation";
import { authMiddleware, requireJwtSecret } from "../middleware/auth";
import type { AppEnv } from "../types";

const ACCESS_TTL_SECONDS = 3600; // 1 hour
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

export const authRoutes = new Hono<AppEnv>();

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

authRoutes.post("/register", async (c) => {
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
  return c.json({ user: { id, username }, ...tokens }, 201);
});

authRoutes.post("/login", async (c) => {
  const body = await c.req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";

  if (!username || !password) {
    return c.json({ error: "Username and password are required" }, 400);
  }

  const user = await c.env.DB.prepare(
    "SELECT id, username, password_hash FROM users WHERE username = ?",
  )
    .bind(username)
    .first<{ id: string; username: string; password_hash: string }>();

  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return c.json({ error: "Invalid username or password" }, 401);
  }

  const now = c.get("now")();
  const tokens = await issueTokens(c.env, { id: user.id, username: user.username }, now);
  return c.json({ user: { id: user.id, username: user.username }, ...tokens });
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
    `SELECT rt.user_id, rt.expires_at, u.username
     FROM refresh_tokens rt
     JOIN users u ON u.id = rt.user_id
     WHERE rt.token_hash = ?`,
  )
    .bind(hash)
    .first<{ user_id: string; expires_at: number; username: string }>();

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

  const tokens = await issueTokens(c.env, { id: row.user_id, username: row.username }, now);
  return c.json({ user: { id: row.user_id, username: row.username }, ...tokens });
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

authRoutes.get("/me", authMiddleware, (c) => {
  return c.json({ user: c.get("user") });
});
