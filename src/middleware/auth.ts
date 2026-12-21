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

  try {
    const secret = requireJwtSecret(c.env.JWT_SECRET);
    const payload = await verify(token, secret, "HS256");
    if (typeof payload.sub !== "string" || typeof payload.username !== "string") {
      return c.json({ error: "Invalid token payload" }, 401);
    }
    c.set("user", { id: payload.sub, username: payload.username });
    await next();
  } catch {
    return c.json({ error: "Invalid or expired token" }, 401);
  }
};
