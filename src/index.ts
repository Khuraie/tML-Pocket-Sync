import { Hono } from "hono";
import { cors } from "hono/cors";
import { purgeExpiredData } from "./lib/cleanup";
import { authRoutes } from "./routes/auth";
import { groupRoutes } from "./routes/groups";
import { hostRoutes } from "./routes/host";
import { syncRoutes } from "./routes/sync";
import type { AppEnv, Env } from "./types";

export function createApp(options?: { now?: () => number }) {
  const app = new Hono<AppEnv>();
  const nowFn = options?.now ?? (() => Date.now());

  app.use("*", cors());
  app.use("*", async (c, next) => {
    c.set("now", nowFn);
    await next();
  });

  app.get("/health", (c) => c.json({ ok: true, service: "tml-pocket-sync" }));

  app.route("/auth", authRoutes);
  app.route("/groups", groupRoutes);
  app.route("/groups", hostRoutes);
  app.route("/groups", syncRoutes);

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
