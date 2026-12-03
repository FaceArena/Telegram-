# Telegram Voice Rooms

Telegram group voice/video rooms using Telegram Mini Apps, Cloudflare Workers + Durable Objects, and LiveKit Cloud SFU.

## Product rules

- A group member creates a room with `/создать комнату` (also `/create_room`).
- The bot posts a deep link in the same source group.
- A room is not listed publicly and is bound to its originating group.
- The backend verifies Telegram Mini App `initData` and checks current group membership with Bot API `getChatMember`.
- Four participants maximum, including the creator.
- Multiple independent rooms may exist in one group.
- The last participant leaving closes the room.
- The existing `voice-chat.html` visual design is preserved; only participant rendering and LiveKit behavior were connected.

## Worker environment

Set these as Worker secrets/variables (never commit real values):

| Name | Type | Purpose |
| --- | --- | --- |
| `BOT_TOKEN` | Secret | Telegram bot token |
| `TELEGRAM_WEBHOOK_SECRET` | Secret | Telegram webhook secret token |
| `ROOM_SESSION_SECRET` | Secret | At least 32 random characters; signs room-scoped 12-hour sessions |
| `LIVEKIT_API_KEY` | Secret | LiveKit API key |
| `LIVEKIT_API_SECRET` | Secret | LiveKit API secret |
| `MINI_APP_URL` | Variable | Base Telegram Mini App link, e.g. `https://t.me/YourBot/voice` |
| `LIVEKIT_URL` | Variable | LiveKit WebSocket URL, e.g. `wss://your-project.livekit.cloud` |
| `APP_ORIGIN` | Variable | Exact HTTPS origin hosting the Mini App |
| `USERNAME_CHECKER_URL` | Variable | Optional private verifier endpoint; must return `{ | `TELEGRAM_API_ID` | Secret | Telegram application API ID |\n| `TELEGRAM_API_HASH` | Secret | Telegram application API Hash |\n| `USERNAME_ADMIN_KEY` | Secret | Private key for one-time service-account QR authorization |\n"available\": true }` only after a Telegram-authenticated availability check |

LiveKit participant tokens are short-lived (10 minutes); LiveKit Cloud refreshes tokens for connected participants, and the Worker revokes tokens when a participant leaves. The bot must be an administrator in each group for reliable `getChatMember` checks. Grant only the permissions needed to post messages and inspect membership.

## Cloudflare resources

The Worker requires one Durable Object binding named `ROOMS` pointing to `RoomCoordinator`, with a SQLite-backed Durable Object migration. This repository previously had no Cloudflare project configuration, so do not add a Wrangler config by hand. Initialize/configure the project with the current Cloudflare `cf` CLI, then bind the class and create its first SQLite migration according to the current Cloudflare documentation.

The worker source exports `RoomCoordinator` as its Durable Object class.

## Install and checks

From `worker/`:

```sh
npm install
npm run check:html
npm run typecheck
npm test
```

## Telegram webhook

Configure Telegram's webhook URL as:

```
https://YOUR-WORKER-DOMAIN/telegram/webhook
```

Set the same random secret in Telegram's `secret_token` parameter and Worker secret `TELEGRAM_WEBHOOK_SECRET`.

## Mini App API contract

Send raw Telegram Web App `initData` in `X-Telegram-Init-Data` for the initial join. The API then returns a room-scoped 12-hour session token used in `X-Room-Session` for heartbeats and leave requests.

- `POST /api/rooms/:roomId/join` — validates initData, verifies source-group membership, reserves a seat, and returns a short-lived LiveKit token.
- `POST /api/rooms/:roomId/heartbeat` — refreshes the participant lease.
- `POST /api/rooms/:roomId/leave` — releases the seat and closes the room when empty.
- `GET /health` — health check.

The deep-link `startapp` value is `vr_<32-character-room-id>`; the backend requires that exact value in signed Telegram initData. Do not trust URL parameters or `initDataUnsafe` for authorization.

## Important implementation boundary

The current HTML frontend now calls the Worker API and loads the LiveKit browser SDK from jsDelivr. Set the empty `meta[name="voice-rooms-api"]` value in `voice-chat.html` to the deployed Worker origin if the Mini App and Worker use different origins; otherwise same-origin routing is used. Configure `APP_ORIGIN` to the exact Mini App origin for CORS. LiveKit credentials must only exist as Worker secrets. The frontend has not yet been tested in a deployed Telegram Mini App, so camera/microphone permissions, Safari playback, and LiveKit reconnection still require an end-to-end test.

## Username search

Username search is operated directly in the bot's private chat. The inline menu offers 5-letter names, 10-letter combinations, and Russian-word translation. Search state and already-returned names are stored per Telegram user in Durable Objects. Each result has a `Скинуть` link and a `Следующий` action. The old browser MTProto login page and per-user session endpoints have been removed.

**Availability verification uses Telegram MTProto directly.** The Worker connects with GramJS and calls `account.checkUsername` through a dedicated service-account session. The session is encrypted with AES-GCM and stored in the existing Durable Object SQLite storage; it is never written to the repository or logs. End users do not sign in.

For the one-time service-account authorization, open `/admin/username-auth#<USERNAME_ADMIN_KEY>` on the Worker domain and scan the QR code with Telegram. If the account has two-step verification enabled, enter its password only in that private page; it is held in memory for the authentication flow and is not persisted. Keep `USERNAME_ADMIN_KEY` secret.
