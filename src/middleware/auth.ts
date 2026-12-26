import type { MiddlewareHandler } from "hono";
import { verify } from "hono/jwt";
import type { AppEnv } from "../types";

export function requireJwtSecret(secret: string | undefined): string {
  if (!secret || secret.length < 16) {
    throw new Error("JWT_SECRET is not configured (must be at least 16 characters)");
  }
  return secret;
}

export const authMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const header = c.req.header("Authorization");
  if (!header?.startsWith("Bearer ")) {
    return c.json({ error: "Missing or invalid Authorization header" }, 401);
  }
  const token = header.slice(7).trim();
  if (!token) {
    return c.json({ error: "Missing bearer token" }, 401);
  }

  let userId: string;
  let username: string;
  try {
    const secret = requireJwtSecret(c.env.JWT_SECRET);
    const payload = await verify(token, secret, "HS256");
    if (typeof payload.sub !== "string" || typeof payload.username !== "string") {
      return c.json({ error: "Invalid token payload" }, 401);
    }
    userId = payload.sub;
    username = payload.username;
  } catch {
    return c.json({ error: "Invalid or expired token" }, 401);
  }

  const row = await c.env.DB.prepare("SELECT id, banned_at FROM users WHERE id = ?")
    .bind(userId)
    .first<{ id: string; banned_at: number | null }>();
  if (!row) {
    return c.json({ error: "Account not found" }, 401);
  }
  if (row.banned_at !== null) {
    return c.json({ error: "Account is suspended" }, 403);
  }

  c.set("user", { id: userId, username });
  await next();
};
