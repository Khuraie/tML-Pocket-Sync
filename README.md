# tML-Pocket-Sync

Lightweight, zero-egress backend for **[tML-Pocket-Hoster](https://github.com/ItzOliverGuys/tML-Pocket-Hoster)** built on **Cloudflare Workers + D1 (SQLite) + R2**.

Lets a group of players share one Terraria / tModLoader world and modpack where **any member can host one at a time** — with automatic world sync, live FRP join-address sharing, and rollback snapshots — without hitting compute-hour limits or needing both phones online at once.

## Features

- **Accounts & Anti-Abuse:** Supports **Discord OAuth** (1 account per Discord ID, checks minimum Discord account age from snowflake — default 14 days — plus optional required Discord server membership) to stop VPN/burner-account abuse, alongside optional username/password auth for self-hosters (`PBKDF2-SHA256`, 100k iterations).
- **Storage Protections:** **40 MiB** single-upload cap, **80 MiB** per-account storage cap, **8 GiB** global hard cap (staying under R2's 10 GB free tier), Workshop-only mod sync by default (`ALLOW_CUSTOM_MOD_UPLOADS = "false"`), 7-day idle rollback trimming, 30-day inactivity expiry with 7-day advance warning, orphan custom mod GC, and `ADMIN_SECRET` stats/ban nuke endpoints.
- **Groups:** Create a group, share an 8-character invite code, manage members (`owner` / `member`), rotate invites.
- **Single-Host Lease:** Atomic DB lock (`POST /groups/:id/host/claim`) with a 180-second TTL renewed by 60–90s heartbeats. Carries the active host's live `frp` join address and auto-expires if the host's phone crashes or loses signal.
- **World & Config Sync:** Streams `zstd`-compressed world bundles (`.wld`, `.twld`, `serverconfig.txt`, `ModConfigs/`) directly to R2 with built-in SHA-256 verification, optimistic revision checks (`X-Base-Revision`), `If-None-Match` (`304`) skip, automatic retention of the last **2 snapshots** (latest + 1 rollback), and **30-day inactivity auto-expiry with a 7-day advance warning** (`world.expiryWarning` + `POST /groups/:id/world/keep-alive`).
- **Workshop-First Mod Sync:** Syncs `enabled.json` + Steam Workshop IDs so Hoster downloads mods via its built-in SteamKit2 downloader, with deduplicated custom `.tmod` blob uploads for non-Workshop mods.

## Quick Deploy (Cloudflare Free Tier)

```bash
pnpm install

# 1. Create D1 database & R2 bucket (paste the returned database_id into wrangler.toml)
pnpm exec wrangler d1 create tml-pocket-sync
pnpm exec wrangler r2 bucket create tml-pocket-sync-blobs

# 2. Apply schema migration
pnpm run db:migrate:remote

# 3. Set JWT signing secret (at least 32 random chars)
pnpm exec wrangler secret put JWT_SECRET

# Optional (recommended for public instances): enable Discord OAuth + Admin API
# In Discord Developer Portal -> OAuth2 -> Redirects, add:
#   https://<your-worker>.workers.dev/auth/discord/callback
pnpm exec wrangler secret put DISCORD_CLIENT_ID
pnpm exec wrangler secret put DISCORD_CLIENT_SECRET
pnpm exec wrangler secret put ADMIN_SECRET

# 4. Deploy
pnpm run deploy
```

### Local Development & Tests

```bash
cp .dev.vars.example .dev.vars
pnpm db:migrate:local
pnpm dev

# Run typecheck & integration tests
pnpm typecheck
pnpm test
```

## API Overview

### Auth & Admin
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/auth/config` | Public auth capabilities (`discordEnabled`, password flags, storage limits) |
| `GET` | `/auth/discord/start` | Starts Discord OAuth (`?client=android\|ios\|desktop\|web`, optional `&port=<1024-65535>` for desktop loopback) |
| `GET` | `/auth/discord/callback` | Discord OAuth callback (enforces account age, optional guild, ban list; issues 5-min one-time login code) |
| `POST` | `/auth/discord/exchange` | `{ code }` → exchanges one-time code for `{ user, accessToken, refreshToken }` |
| `POST` | `/auth/register` | `{ username, password }` → `{ user, accessToken, refreshToken }` (auto-disabled when Discord OAuth is enabled) |
| `POST` | `/auth/login` | `{ username, password }` → `{ user, accessToken, refreshToken }` |
| `POST` | `/auth/refresh` | `{ refreshToken }` → rotates refresh token & returns new tokens |
| `POST` | `/auth/logout` | `{ refreshToken }` → revokes refresh token |
| `GET` | `/auth/me` | Current authenticated user + per-account storage usage |
| `GET` | `/admin/stats` | `Bearer <ADMIN_SECRET>`: total R2 usage, counts, top storage accounts |
| `POST` | `/admin/ban` | `Bearer <ADMIN_SECRET>`: `{ userId?, username?, discordId?, reason?, deleteOwnedGroups? }` — bans & deletes blobs |
| `POST` | `/admin/unban` | `Bearer <ADMIN_SECRET>`: `{ userId?, username?, discordId? }` — unbans account & Discord ID |

### Groups (requires `Authorization: Bearer <accessToken>`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/groups` | List your groups + live host status |
| `POST` | `/groups` | `{ name, software?, softwareVersion?, worldName? }` → create group |
| `POST` | `/groups/join` | `{ inviteCode }` → join group |
| `GET` | `/groups/:id` | Group details, members, host status, latest world & mod manifest |
| `POST` | `/groups/:id/invite/rotate` | Owner only: generate a new invite code |
| `POST` | `/groups/:id/leave` | Leave group (transfers ownership or deletes if last member) |
| `DELETE` | `/groups/:id/members/:userId` | Owner only: kick member & release their lease if active |
| `DELETE` | `/groups/:id` | Owner only: delete group & purge snapshots |

### Single-Host Lease
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/groups/:id/host/claim` | Claim exclusive host lease (`409` if someone else is hosting). Returns `leaseToken`, `worldRevision`, `modManifestRevision`. |
| `POST` | `/groups/:id/host/heartbeat` | Header `X-Host-Lease`. Extends lease TTL and optionally updates `{ address }` once FRP connects. |
| `POST` | `/groups/:id/host/release` | Header `X-Host-Lease`. Immediately releases host lock on server stop. |

### World & Mod Sync
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `PUT` | `/groups/:id/world` | Header `X-Host-Lease`, `X-World-Sha256`, `X-Base-Revision`, optional `X-World-Name`. Body: raw `.zst` bundle stream. |
| `GET` | `/groups/:id/world` | Streams latest world bundle (or `?revision=N`). Supports `If-None-Match: "<sha256>"` → `304`. |
| `GET` | `/groups/:id/world/snapshots` | Lists retained snapshots (default last 2) for rollback. |
| `POST` | `/groups/:id/world/keep-alive` | Resets the 30-day inactivity timer without uploading a new snapshot. |
| `GET` | `/groups/:id/mods` | Current mod manifest (`enabled`, `workshopIds`, `customMods`). |
| `PUT` | `/groups/:id/mods` | Owner or active host: update mod manifest. |
| `PUT` | `/groups/:id/mods/custom/:sha256` | Owner or active host, header `X-Filename: Foo.tmod`. Deduplicated custom `.tmod` upload. |
| `GET` | `/groups/:id/mods/custom/:sha256` | Group member: download a custom `.tmod` referenced by the group manifest. |

## Recommended `tML-Pocket-Hoster` Client Flow

1. **Before starting server:**
   - Call `POST /groups/:id/host/claim`. If `409`, show who is currently hosting and their live `host.address` so the user can join instead.
   - If `worldRevision` is ahead of local revision, call `GET /groups/:id/world` (with `If-None-Match`), unpack `.wld` / `.twld` / `ModConfigs/`.
   - Call `GET /groups/:id/mods`, sync Workshop mods via Hoster's SteamKit2 bridge + download any missing `customMods`.
2. **While hosting:**
   - Send `POST /groups/:id/host/heartbeat` every **60–90s** (include `{ address }` as soon as FRP prints the public address).
   - Every **5–10 minutes**: send `save` to Terraria console, wait for `"Saved world"` (or copy via `WorldSnapshotStore`), `zstd`-compress, compute SHA-256, and `PUT /groups/:id/world` only if the hash changed.
3. **On stop:**
   - Stop server cleanly, run one final `PUT /groups/:id/world`, then call `POST /groups/:id/host/release`.
4. **Custom Sync Server URL (recommended):**
   - Expose a configurable base URL setting in the app so any friend group can self-host their own free Cloudflare Worker using this repo.
