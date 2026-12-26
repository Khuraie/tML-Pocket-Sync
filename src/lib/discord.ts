import { USERNAME_RE } from "./validation";

const DISCORD_EPOCH_MS = 1420070400000n;
const SNOWFLAKE_RE = /^\d{17,20}$/;

export interface DiscordUserProfile {
  id: string;
  username: string;
  globalName: string | null;
}

export function discordSnowflakeCreatedAtMs(discordId: string): number | null {
  if (!SNOWFLAKE_RE.test(discordId)) return null;
  try {
    return Number((BigInt(discordId) >> 22n) + DISCORD_EPOCH_MS);
  } catch {
    return null;
  }
}

export function sanitizeDiscordUsername(raw: string, discordId: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9_.-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 32);
  if (USERNAME_RE.test(cleaned)) return cleaned;
  const fallback = `user_${discordId.slice(-6)}`;
  return fallback.slice(0, 32);
}

export function buildDiscordAuthorizeUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  requireGuild: boolean;
}): string {
  const url = new URL("https://discord.com/oauth2/authorize");
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", params.requireGuild ? "identify guilds" : "identify");
  url.searchParams.set("state", params.state);
  return url.toString();
}

export async function exchangeDiscordOAuthCode(
  fetchFn: typeof fetch,
  params: {
    clientId: string;
    clientSecret: string;
    code: string;
    redirectUri: string;
  },
): Promise<{ accessToken: string }> {
  const body = new URLSearchParams({
    client_id: params.clientId,
    client_secret: params.clientSecret,
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirectUri,
  });
  const res = await fetchFn("https://discord.com/api/v10/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!res.ok) {
    throw new Error(`Discord token exchange failed (${res.status})`);
  }
  const data = (await res.json()) as { access_token?: string };
  if (!data.access_token) {
    throw new Error("Discord token response missing access_token");
  }
  return { accessToken: data.access_token };
}

export async function fetchDiscordUser(
  fetchFn: typeof fetch,
  accessToken: string,
): Promise<DiscordUserProfile> {
  const res = await fetchFn("https://discord.com/api/v10/users/@me", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`Discord user lookup failed (${res.status})`);
  }
  const data = (await res.json()) as { id?: string; username?: string; global_name?: string | null };
  if (!data.id || !SNOWFLAKE_RE.test(data.id) || !data.username) {
    throw new Error("Discord user response missing id or username");
  }
  return {
    id: data.id,
    username: data.username,
    globalName: data.global_name ?? null,
  };
}

export async function checkDiscordGuildMembership(
  fetchFn: typeof fetch,
  accessToken: string,
  requiredGuildId: string,
): Promise<boolean> {
  const res = await fetchFn("https://discord.com/api/v10/users/@me/guilds", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`Discord guild lookup failed (${res.status})`);
  }
  const guilds = (await res.json()) as Array<{ id?: string }>;
  return Array.isArray(guilds) && guilds.some((g) => g?.id === requiredGuildId);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderOAuthResultHtml(options: {
  ok: boolean;
  title: string;
  message: string;
  loginCode?: string;
  deepLinkUrl?: string;
  actionLinkUrl?: string;
  actionLinkLabel?: string;
}): string {
  const title = escapeHtml(options.title);
  const message = escapeHtml(options.message);
  const loginCode = options.loginCode ? escapeHtml(options.loginCode) : "";
  const deepLinkHref = options.deepLinkUrl ? escapeHtml(options.deepLinkUrl) : "";
  const actionHref =
    options.actionLinkUrl && /^https?:\/\//i.test(options.actionLinkUrl)
      ? escapeHtml(options.actionLinkUrl)
      : "";
  const actionLabel = options.actionLinkLabel ? escapeHtml(options.actionLinkLabel) : "Open Link";
  const accent = options.ok ? "#a3e635" : "#f87171";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${title} — tML Pocket Sync</title>
  <style>
    :root { color-scheme: dark; }
    body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:#0d1016; color:#eef2f7; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; box-sizing:border-box; }
    .card { width:100%; max-width:440px; background:#161b24; border:1px solid #263042; border-radius:16px; padding:24px; box-shadow:0 16px 40px rgba(0,0,0,.45); }
    .badge { display:inline-block; font-size:12px; font-weight:700; letter-spacing:.04em; text-transform:uppercase; color:${accent}; margin-bottom:8px; }
    h1 { margin:0 0 10px; font-size:22px; }
    p { margin:0 0 16px; color:#b4bfd0; line-height:1.5; font-size:14px; }
    .btn { display:block; width:100%; box-sizing:border-box; text-align:center; padding:12px 16px; border-radius:10px; font-weight:700; font-size:15px; text-decoration:none; border:none; cursor:pointer; background:#a3e635; color:#0b1106; margin-bottom:10px; }
    .btn-secondary { background:#232b3a; color:#eef2f7; border:1px solid #344056; }
    .code-box { background:#0c0f15; border:1px solid #2a3447; border-radius:10px; padding:12px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:13px; word-break:break-all; color:#d7f998; margin:12px 0; user-select:all; }
    .hint { font-size:12px; color:#8895aa; margin-top:8px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">tML Pocket Sync</div>
    <h1>${title}</h1>
    <p>${message}</p>
    ${deepLinkHref ? `<a class="btn" id="open-app" href="${deepLinkHref}">Return to tML Pocket Hoster</a>` : ""}
    ${actionHref ? `<a class="btn" href="${actionHref}" rel="noopener noreferrer">${actionLabel}</a>` : ""}
    ${
      loginCode
        ? `<div class="code-box" id="login-code">${loginCode}</div>
    <button class="btn btn-secondary" type="button" id="copy-btn">Copy Sign-In Code</button>
    <p class="hint">If the app didn't open automatically, copy this one-time code (valid 5 min) and paste it into <b>Shared Servers → Paste Sign-In Code</b>.</p>`
        : ""
    }
  </div>
  <script>
    (function () {
      var codeEl = document.getElementById("login-code");
      var copyBtn = document.getElementById("copy-btn");
      if (copyBtn && codeEl) {
        copyBtn.addEventListener("click", function () {
          var text = codeEl.textContent || "";
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () { copyBtn.textContent = "Copied!"; });
          } else {
            var r = document.createRange();
            r.selectNodeContents(codeEl);
            var s = window.getSelection();
            s.removeAllRanges();
            s.addRange(r);
            document.execCommand("copy");
            copyBtn.textContent = "Copied!";
          }
        });
      }
      var openApp = document.getElementById("open-app");
      if (openApp) {
        setTimeout(function () { window.location.href = openApp.getAttribute("href"); }, 120);
      }
    })();
  </script>
</body>
</html>`;
}
