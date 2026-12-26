import { Hono } from "hono";
import { cors } from "hono/cors";
import { purgeExpiredData } from "./lib/cleanup";
import { adminRoutes } from "./routes/admin";
import { authRoutes } from "./routes/auth";
import { groupRoutes } from "./routes/groups";
import { hostRoutes } from "./routes/host";
import { syncRoutes } from "./routes/sync";
import type { AppEnv, Env } from "./types";

export function createApp(options?: { now?: () => number; fetchFn?: typeof fetch }) {
  const app = new Hono<AppEnv>();
  const nowFn = options?.now ?? (() => Date.now());
  const fetchFn = options?.fetchFn ?? ((input, init) => fetch(input, init));

  app.use("*", cors());
  app.use("*", async (c, next) => {
    c.set("now", nowFn);
    c.set("fetchFn", fetchFn);
    await next();
  });

  app.get("/health", (c) => c.json({ ok: true, service: "tml-pocket-sync" }));

  app.route("/auth", authRoutes);
  app.route("/groups", groupRoutes);
  app.route("/groups", hostRoutes);
  app.route("/groups", syncRoutes);
  app.route("/admin", adminRoutes);

  app.notFound((c) => c.json({ error: "Not found" }, 404));
  app.onError((err, c) => {
    console.error("Unhandled error:", err);
    return c.json({ error: "Internal server error" }, 500);
  });

  return app;
}

const app = createApp();

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(
      purgeExpiredData(env).then((summary) => {
        console.log("Daily cleanup complete:", JSON.stringify(summary));
      }),
    );
  },
} satisfies ExportedHandler<Env>;
