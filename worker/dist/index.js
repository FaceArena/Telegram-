// worker/src/rooms/RoomCoordinator.ts
import { DurableObject } from "cloudflare:workers";

// worker/src/livekit/jwt.ts
function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function encodeJson(value) {
  return base64Url(new TextEncoder().encode(JSON.stringify(value)));
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature2 = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return base64Url(new Uint8Array(signature2));
}
async function createLiveKitJwt(apiKey, apiSecret, claims) {
  const header = encodeJson({ alg: "HS256", typ: "JWT" });
  const payload = encodeJson(claims);
  const unsigned = header + "." + payload;
  return unsigned + "." + await sign(unsigned, apiSecret);
}
async function createParticipantToken(apiKey, apiSecret, roomName, identity, displayName2) {
  const now = Math.floor(Date.now() / 1e3);
  return createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: identity,
    name: displayName2.slice(0, 80),
    nbf: now - 5,
    exp: now + 10 * 60,
    video: {
      roomJoin: true,
      room: roomName,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true
    }
  });
}
async function createRoomOnLiveKit(livekitUrl, apiKey, apiSecret, roomName) {
  const host = livekitUrl.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:").replace(/\/+$/, "");
  const now = Math.floor(Date.now() / 1e3);
  const token = await createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: "telegram-voice-rooms",
    nbf: now - 5,
    exp: now + 60,
    video: { roomCreate: true }
  });
  const response = await fetch(host + "/twirp/livekit.RoomService/CreateRoom", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      name: roomName,
      emptyTimeout: 900,
      maxParticipants: 4
    })
  });
  if (!response.ok && response.status !== 409) {
    const detail = await response.text();
    throw new Error("LiveKit room creation failed: " + response.status + " " + detail.slice(0, 300));
  }
}
async function removeParticipantFromLiveKit(livekitUrl, apiKey, apiSecret, roomName, identity) {
  const host = livekitUrl.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:").replace(/\/+$/, "");
  const now = Math.floor(Date.now() / 1e3);
  const token = await createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: "telegram-voice-rooms-admin",
    nbf: now - 5,
    exp: now + 60,
    video: {
      roomAdmin: true,
      room: roomName
    }
  });
  const response = await fetch(host + "/twirp/livekit.RoomService/RemoveParticipant", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      room: roomName,
      identity,
      revokeTokenTs: String(now)
    })
  });
  if (!response.ok) {
    const detail = await response.text();
    if (/participant does not exist/i.test(detail)) return;
    throw new Error("LiveKit participant revocation failed: " + response.status + " " + detail.slice(0, 300));
  }
}

// worker/src/rooms/RoomCoordinator.ts
var RoomCoordinator = class extends DurableObject {
  roomEnv;
  constructor(ctx, env) {
    super(ctx, env);
    this.roomEnv = env;
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS room (room_id TEXT PRIMARY KEY, group_id TEXT NOT NULL, creator_id TEXT NOT NULL, creator_name TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT NOT NULL, livekit_room_name TEXT NOT NULL, telegram_message_id INTEGER)"
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS participants (user_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, username TEXT, photo_url TEXT, joined_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, revoking INTEGER NOT NULL DEFAULT 0, mic_enabled INTEGER NOT NULL DEFAULT 0)"
      );
      try {
        this.ctx.storage.sql.exec("ALTER TABLE participants ADD COLUMN photo_url TEXT");
      } catch {
      }
      try {
        this.ctx.storage.sql.exec("ALTER TABLE participants ADD COLUMN mic_enabled INTEGER NOT NULL DEFAULT 0");
      } catch {
      }
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS banned_participants (user_id TEXT PRIMARY KEY, banned_at INTEGER NOT NULL)"
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_session_values (storage_key TEXT PRIMARY KEY, encrypted_value TEXT NOT NULL, updated_at INTEGER NOT NULL)"
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_search_state (user_id TEXT PRIMARY KEY, mode TEXT NOT NULL, updated_at INTEGER NOT NULL)"
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_search_seen (user_id TEXT NOT NULL, username TEXT NOT NULL, shown_at INTEGER NOT NULL, PRIMARY KEY(user_id, username))"
      );
    });
  }
  async getUsernameSessionValue(key) {
    const row = this.ctx.storage.sql.exec(
      "SELECT encrypted_value AS encryptedValue FROM username_session_values WHERE storage_key = ?",
      key
    ).toArray()[0];
    return row?.encryptedValue ?? null;
  }
  async setUsernameSessionValue(key, encryptedValue) {
    this.ctx.storage.sql.exec(
      "INSERT INTO username_session_values (storage_key, encrypted_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(storage_key) DO UPDATE SET encrypted_value = excluded.encrypted_value, updated_at = excluded.updated_at",
      key,
      encryptedValue,
      Date.now()
    );
  }
  async deleteUsernameSessionValues(key) {
    if (key) {
      this.ctx.storage.sql.exec("DELETE FROM username_session_values WHERE storage_key = ?", key);
    } else {
      this.ctx.storage.sql.exec("DELETE FROM username_session_values");
    }
  }
  async getUsernameSearchMode(userId) {
    const row = this.ctx.storage.sql.exec(
      "SELECT mode FROM username_search_state WHERE user_id = ?",
      userId
    ).toArray()[0];
    return row?.mode ?? null;
  }
  async setUsernameSearchMode(userId, mode) {
    if (mode === null) {
      this.ctx.storage.sql.exec("DELETE FROM username_search_state WHERE user_id = ?", userId);
      return;
    }
    this.ctx.storage.sql.exec(
      "INSERT INTO username_search_state (user_id, mode, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
      userId,
      mode,
      Date.now()
    );
  }
  async getSeenUsernames(userId) {
    return this.ctx.storage.sql.exec(
      "SELECT username FROM username_search_seen WHERE user_id = ? ORDER BY shown_at DESC LIMIT 5000",
      userId
    ).toArray().map((row) => row.username);
  }
  async markUsernameSeen(userId, username) {
    this.ctx.storage.sql.exec(
      "INSERT INTO username_search_seen (user_id, username, shown_at) VALUES (?, ?, ?) ON CONFLICT(user_id, username) DO NOTHING",
      userId,
      username.toLowerCase(),
      Date.now()
    );
  }
  async createRoom(input) {
    const existing = this.ctx.storage.sql.exec(
      "SELECT room_id AS roomId, group_id AS groupId, creator_id AS creatorId FROM room LIMIT 1"
    ).toArray();
    if (existing.length) {
      if (existing[0].groupId !== input.groupId || existing[0].creatorId !== input.creatorId) {
        throw new Error("Room identity conflict");
      }
      return this.getSnapshot().room;
    }
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO room (room_id, group_id, creator_id, creator_name, created_at, status, livekit_room_name) VALUES (?, ?, ?, ?, ?, 'active', ?)",
      input.roomId,
      input.groupId,
      input.creatorId,
      input.creatorName,
      now,
      input.livekitRoomName
    );
    return (await this.getSnapshot()).room;
  }
  async setTelegramMessageId(messageId) {
    this.ctx.storage.sql.exec("UPDATE room SET telegram_message_id = ? WHERE room_id IS NOT NULL", messageId);
  }
  getSnapshot() {
    const rows = this.ctx.storage.sql.exec(
      "SELECT room_id AS roomId, group_id AS groupId, creator_id AS creatorId, creator_name AS creatorName, created_at AS createdAt, status, livekit_room_name AS livekitRoomName, telegram_message_id AS telegramMessageId FROM room LIMIT 1"
    ).toArray();
    if (!rows.length) throw new Error("Room not found");
    const participants = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId, display_name AS displayName, username, photo_url AS photoUrl, joined_at AS joinedAt, last_seen AS lastSeen, mic_enabled AS micEnabled FROM participants ORDER BY joined_at ASC"
    ).toArray();
    return { room: rows[0], participants, capacity: 4 };
  }
  async join(input) {
    const snapshot = this.getSnapshot();
    if (snapshot.room.status !== "active") throw new Error("ROOM_CLOSED");
    const banned = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId FROM banned_participants WHERE user_id = ?",
      input.userId
    ).toArray();
    if (banned.length) throw new Error("ROOM_BANNED");
    const now = Date.now();
    const existing = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId, revoking FROM participants WHERE user_id = ?",
      input.userId
    ).toArray();
    if (existing.length && existing[0].revoking === 1) throw new Error("PARTICIPANT_CLEANUP");
    const count = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants"
    ).one().count;
    if (!existing.length && count >= 4) throw new Error("ROOM_FULL");
    this.ctx.storage.sql.exec(
      "INSERT INTO participants (user_id, display_name, username, photo_url, joined_at, last_seen, revoking, mic_enabled) VALUES (?, ?, ?, ?, ?, ?, 0, 0) ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, username = excluded.username, photo_url = excluded.photo_url, last_seen = excluded.last_seen, mic_enabled = 0",
      input.userId,
      input.displayName,
      input.username ?? null,
      input.photoUrl ?? null,
      now,
      now
    );
    const pendingRevocations = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1"
    ).one().count;
    await this.ctx.storage.setAlarm(now + (pendingRevocations > 0 ? 3e4 : 12e4));
    return this.getSnapshot();
  }
  async heartbeat(userId, micEnabled) {
    const banned = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId FROM banned_participants WHERE user_id = ?",
      userId
    ).toArray();
    if (banned.length) throw new Error("ROOM_BANNED");
    const now = Date.now();
    const result = this.ctx.storage.sql.exec(
      "UPDATE participants SET last_seen = ?, mic_enabled = ? WHERE user_id = ? AND revoking = 0",
      now,
      micEnabled ? 1 : 0,
      userId
    );
    if (result.rowsWritten === 0) throw new Error("NOT_IN_ROOM");
    const pendingRevocations = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1"
    ).one().count;
    await this.ctx.storage.setAlarm(now + (pendingRevocations > 0 ? 3e4 : 12e4));
    return this.getSnapshot();
  }
  async kick(actorId, targetUserId) {
    const room = this.ctx.storage.sql.exec(
      "SELECT creator_id AS creatorId, status FROM room LIMIT 1"
    ).toArray()[0];
    if (!room || room.status !== "active") throw new Error("ROOM_CLOSED");
    if (actorId !== room.creatorId || targetUserId === room.creatorId) throw new Error("FORBIDDEN");
    const actor = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId FROM participants WHERE user_id = ? AND revoking = 0",
      actorId
    ).toArray();
    if (!actor.length) throw new Error("NOT_IN_ROOM");
    this.ctx.storage.sql.exec(
      "INSERT INTO banned_participants (user_id, banned_at) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING",
      targetUserId,
      Date.now()
    );
    this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", targetUserId);
    const count = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants"
    ).one().count;
    let closed = false;
    if (count === 0) {
      this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
      await this.ctx.storage.setAlarm(Date.now() + 24 * 60 * 60 * 1e3);
      closed = true;
    } else {
      const pendingRevocations = this.ctx.storage.sql.exec(
        "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1"
      ).one().count;
      await this.ctx.storage.setAlarm(Date.now() + (pendingRevocations > 0 ? 3e4 : 12e4));
    }
    return { closed, snapshot: this.getSnapshot() };
  }
  async leave(userId) {
    this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", userId);
    const count = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants"
    ).one().count;
    let closed = false;
    if (count === 0) {
      this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
      await this.ctx.storage.setAlarm(Date.now() + 24 * 60 * 60 * 1e3);
      closed = true;
    } else {
      const pendingRevocations = this.ctx.storage.sql.exec(
        "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1"
      ).one().count;
      await this.ctx.storage.setAlarm(Date.now() + (pendingRevocations > 0 ? 3e4 : 12e4));
    }
    return { closed, snapshot: this.getSnapshot() };
  }
  async alarm() {
    const roomState = this.ctx.storage.sql.exec(
      "SELECT status FROM room LIMIT 1"
    ).toArray()[0];
    if (roomState?.status === "closed") {
      await this.ctx.storage.deleteAll();
      return;
    }
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE participants SET revoking = 1 WHERE last_seen < ? AND revoking = 0",
      now - 3e5
    );
    const stale = this.ctx.storage.sql.exec(
      "SELECT user_id AS userId, last_seen AS lastSeen FROM participants WHERE revoking = 1"
    ).toArray();
    let revocationFailed = false;
    for (const participant of stale) {
      try {
        const room2 = this.ctx.storage.sql.exec(
          "SELECT livekit_room_name AS livekitRoomName FROM room LIMIT 1"
        ).one();
        await removeParticipantFromLiveKit(
          this.roomEnv.LIVEKIT_URL,
          this.roomEnv.LIVEKIT_API_KEY,
          this.roomEnv.LIVEKIT_API_SECRET,
          room2.livekitRoomName,
          participant.userId
        );
        this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", participant.userId);
      } catch (error) {
        console.error("LiveKit stale participant cleanup failed", participant.userId, error);
      }
      this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", participant.userId);
    }
    const count = this.ctx.storage.sql.exec(
      "SELECT COUNT(*) AS count FROM participants"
    ).one().count;
    const room = this.ctx.storage.sql.exec(
      "SELECT group_id AS groupId, creator_name AS creatorName, telegram_message_id AS telegramMessageId FROM room LIMIT 1"
    ).toArray()[0];
    if (count > 0) {
      await this.ctx.storage.setAlarm(now + (revocationFailed ? 3e4 : 12e4));
      if (room?.telegramMessageId) {
        await fetch("https://api.telegram.org/bot" + this.roomEnv.BOT_TOKEN + "/editMessageText", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: room.groupId,
            message_id: room.telegramMessageId,
            text: "\u0413\u043E\u043B\u043E\u0441\u043E\u0432\u0430\u044F \u043A\u043E\u043C\u043D\u0430\u0442\u0430 \u0430\u043A\u0442\u0438\u0432\u043D\u0430 \u2014 \u043C\u043E\u0436\u043D\u043E \u043F\u0440\u0438\u0441\u043E\u0435\u0434\u0438\u043D\u0438\u0442\u044C\u0441\u044F\n\u0421\u043E\u0437\u0434\u0430\u0442\u0435\u043B\u044C: " + room.creatorName + "\n\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432: " + count + "/4",
            reply_markup: {
              inline_keyboard: [[{
                text: "\u041F\u0435\u0440\u0435\u0439\u0442\u0438 \u0432 \u043A\u043E\u043C\u043D\u0430\u0442\u0443",
                url: (() => {
                  const launchUrl = new URL(this.roomEnv.MINI_APP_URL);
                  const roomId = this.ctx.storage.sql.exec("SELECT room_id AS roomId FROM room LIMIT 1").one().roomId;
                  launchUrl.searchParams.set("startapp", "vr_" + roomId);
                  return launchUrl.toString();
                })()
              }]]
            }
          })
        }).catch(() => void 0);
      }
      return;
    }
    this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
    await this.ctx.storage.setAlarm(now + 24 * 60 * 60 * 1e3);
    if (room?.telegramMessageId) {
      await fetch("https://api.telegram.org/bot" + this.roomEnv.BOT_TOKEN + "/editMessageText", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: room.groupId,
          message_id: room.telegramMessageId,
          text: "\u0413\u043E\u043B\u043E\u0441\u043E\u0432\u0430\u044F \u043A\u043E\u043C\u043D\u0430\u0442\u0430 \u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043D\u0430",
          reply_markup: { inline_keyboard: [] }
        })
      }).catch(() => void 0);
    }
  }
};

// worker/src/security/telegram.ts
function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmac(key, value) {
  const keyBytes = key instanceof Uint8Array ? new Uint8Array(key.byteLength) : null;
  if (key instanceof Uint8Array && keyBytes) keyBytes.set(key);
  const cryptoKey = key instanceof Uint8Array ? await crypto.subtle.importKey("raw", keyBytes.buffer, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]) : key;
  return crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}
async function verifyTelegramInitData(raw, botToken, nowSeconds = Math.floor(Date.now() / 1e3)) {
  if (!raw || raw.length > 8192) throw new Error("Invalid Telegram initData");
  const params = new URLSearchParams(raw);
  const receivedHash = params.get("hash");
  const authDateValue = params.get("auth_date");
  const userValue = params.get("user");
  if (!receivedHash || !authDateValue || !userValue) throw new Error("Incomplete Telegram initData");
  params.delete("hash");
  const dataCheckString = Array.from(params.entries()).sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => key + "=" + value).join("\n");
  const secret = await hmac(new TextEncoder().encode("WebAppData"), botToken);
  const calculatedHash = hex(await hmac(new Uint8Array(secret), dataCheckString));
  if (!constantTimeEqual(calculatedHash, receivedHash.toLowerCase())) {
    throw new Error("Telegram initData signature mismatch");
  }
  const authDate = Number(authDateValue);
  if (!Number.isSafeInteger(authDate) || authDate > nowSeconds + 30 || nowSeconds - authDate > 3600) {
    throw new Error("Telegram initData expired");
  }
  let user;
  try {
    user = JSON.parse(userValue);
  } catch {
    throw new Error("Invalid Telegram user payload");
  }
  if (!Number.isSafeInteger(user.id) || user.id <= 0) throw new Error("Invalid Telegram user");
  return {
    user,
    authDate,
    startParam: params.get("start_param") ?? void 0
  };
}

// worker/src/security/session.ts
function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function signature(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signed = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return encodeBase64Url(new Uint8Array(signed));
}
function constantTimeEqual2(a, b) {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}
async function createRoomSessionToken(secret, roomId, userId, now = Math.floor(Date.now() / 1e3)) {
  if (!secret || secret.length < 32) throw new Error("ROOM_SESSION_SECRET must contain at least 32 characters");
  const payload = encodeBase64Url(new TextEncoder().encode(JSON.stringify({
    roomId,
    userId,
    expiresAt: now + 12 * 60 * 60
  })));
  return payload + "." + await signature(payload, secret);
}
async function verifyRoomSessionToken(token, secret, expectedRoomId, now = Math.floor(Date.now() / 1e3)) {
  if (!secret || secret.length < 32) throw new Error("Room session signing is not configured");
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new Error("Invalid room session");
  const expected = await signature(parts[0], secret);
  if (!constantTimeEqual2(expected, parts[1])) throw new Error("Invalid room session signature");
  let session;
  try {
    session = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0])));
  } catch {
    throw new Error("Invalid room session payload");
  }
  if (session.roomId !== expectedRoomId || typeof session.userId !== "string" || !/^\d+$/.test(session.userId) || !Number.isSafeInteger(session.expiresAt) || session.expiresAt <= now) {
    throw new Error("Room session expired or invalid");
  }
  return session;
}

// worker/src/index.ts
function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}
function corsHeaders(request, env) {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "Vary": "Origin"
  });
  const origin = request.headers.get("Origin");
  const allowedOrigins = new Set([env.APP_ORIGIN, "https://telegram-voice-rooms.pages.dev"].filter(Boolean));
  if (origin && allowedOrigins.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, X-Telegram-Init-Data, X-Room-Session");
    headers.set("Access-Control-Max-Age", "86400");
  }
  return headers;
}
function apiJson(request, env, data, status = 200) {
  return Response.json(data, { status, headers: corsHeaders(request, env) });
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function telegramApi(env, method, body) {
  const response = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const result = await response.json();
  if (!response.ok || !result.ok) {
    throw new Error("Telegram API " + method + " failed: " + (result.description ?? response.status));
  }
  return result.result;
}
async function authenticate(request, env) {
  const raw = request.headers.get("X-Telegram-Init-Data") ?? "";
  return verifyTelegramInitData(raw, env.BOT_TOKEN);
}
function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replaceAll("+", "-").replaceAll("/", "_");
}
function base64UrlToBytes(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function usernameSessionKey(env, userId) {
  if (!env.BOT_TOKEN) throw new Error("Session encryption is not configured");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.BOT_TOKEN),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const derived = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode("telegram-username-session:v1:" + userId)
  );
  return derived;
}
async function encryptUsernameSession(value, env, userId) {
  const key = await crypto.subtle.importKey("raw", await usernameSessionKey(env, userId), { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(value));
  const packed = new Uint8Array(iv.length + encrypted.byteLength);
  packed.set(iv, 0);
  packed.set(new Uint8Array(encrypted), iv.length);
  return bytesToBase64Url(packed);
}
async function decryptUsernameSession(value, env, userId) {
  const packed = base64UrlToBytes(value);
  if (packed.length < 29) throw new Error("Invalid encrypted session value");
  const key = await crypto.subtle.importKey("raw", await usernameSessionKey(env, userId), { name: "AES-GCM" }, false, ["decrypt"]);
  const iv = packed.slice(0, 12);
  const ciphertext = packed.slice(12);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return new TextDecoder().decode(decrypted);
}
async function usernameSessionStub(env, userId) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("username-session:" + userId));
  const id = Array.from(new Uint8Array(digest).slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return env.ROOMS.getByName(id);
}
async function handleUsernameStorage(request, env) {
  let auth;
  try {
    auth = await authenticate(request, env);
  } catch {
    return apiJson(request, env, { error: "Unauthorized" }, 401);
  }
  let stub;
  try {
    stub = await usernameSessionStub(env, auth.user.id);
  } catch {
    return apiJson(request, env, { error: "Session storage unavailable" }, 503);
  }
  if (request.method === "GET") {
    const key = new URL(request.url).searchParams.get("key") ?? "";
    if (!/^[a-zA-Z0-9_.:-]{1,128}$/.test(key)) return apiJson(request, env, { error: "Invalid storage key" }, 400);
    try {
      const encrypted = await stub.getUsernameSessionValue(key);
      return apiJson(request, env, { value: encrypted ? await decryptUsernameSession(encrypted, env, auth.user.id) : null });
    } catch (error) {
      console.error("Username session read failed", error);
      return apiJson(request, env, { error: "Could not read encrypted session" }, 500);
    }
  }
  if (request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    if (typeof body.key !== "string" || !/^[a-zA-Z0-9_.:-]{1,128}$/.test(body.key) || typeof body.value !== "string" || body.value.length > 65536) {
      return apiJson(request, env, { error: "Invalid storage payload" }, 400);
    }
    try {
      const encrypted = await encryptUsernameSession(body.value, env, auth.user.id);
      await stub.setUsernameSessionValue(body.key, encrypted);
      return apiJson(request, env, { ok: true });
    } catch (error) {
      console.error("Username session write failed", error);
      return apiJson(request, env, { error: "Could not save encrypted session" }, 500);
    }
  }
  if (request.method === "DELETE") {
    const key = new URL(request.url).searchParams.get("key") ?? "";
    if (key && !/^[a-zA-Z0-9_.:-]{1,128}$/.test(key)) return apiJson(request, env, { error: "Invalid storage key" }, 400);
    try {
      await stub.deleteUsernameSessionValues(key || void 0);
      return apiJson(request, env, { ok: true });
    } catch {
      return apiJson(request, env, { error: "Could not delete encrypted session" }, 500);
    }
  }
  return apiJson(request, env, { error: "Method not allowed" }, 405);
}
async function handleUsernameConfig(request, env) {
  let auth;
  try {
    auth = await authenticate(request, env);
  } catch {
    return apiJson(request, env, { error: "\u041E\u0442\u043A\u0440\u043E\u0439 \u043F\u043E\u0438\u0441\u043A \u0447\u0435\u0440\u0435\u0437 \u043A\u043D\u043E\u043F\u043A\u0443 \u0432 \u043B\u0438\u0447\u043D\u043E\u043C \u0447\u0430\u0442\u0435 \u0431\u043E\u0442\u0430." }, 401);
  }
  if (!env.TELEGRAM_API_ID || !env.TELEGRAM_API_HASH) {
    return apiJson(request, env, { error: "MTProto API \u043D\u0435 \u043D\u0430\u0441\u0442\u0440\u043E\u0435\u043D \u043D\u0430 \u0441\u0435\u0440\u0432\u0435\u0440\u0435." }, 503);
  }
  const apiId = Number(env.TELEGRAM_API_ID);
  if (!Number.isSafeInteger(apiId) || apiId <= 0) {
    return apiJson(request, env, { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u043A\u043E\u043D\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u044F MTProto." }, 503);
  }
  return apiJson(request, env, { apiId, apiHash: env.TELEGRAM_API_HASH, telegramUserId: auth.user.id });
}
var USERNAME_WORDS = [
  "amber",
  "apple",
  "arrow",
  "bloom",
  "brave",
  "cloud",
  "coral",
  "crane",
  "dream",
  "eagle",
  "earth",
  "ember",
  "flame",
  "flora",
  "focus",
  "fresh",
  "glory",
  "grace",
  "green",
  "happy",
  "heart",
  "honey",
  "light",
  "lucky",
  "magic",
  "mango",
  "maple",
  "ocean",
  "olive",
  "orbit",
  "peace",
  "pearl",
  "pixel",
  "power",
  "pride",
  "quest",
  "quiet",
  "river",
  "royal",
  "shine",
  "solar",
  "spark",
  "spice",
  "stone",
  "storm",
  "sunny",
  "swift",
  "tiger",
  "trust",
  "vivid",
  "water",
  "white",
  "world",
  "young",
  "zebra",
  "zenit",
  "angel",
  "basic",
  "clear",
  "dream"
];
function usernameCandidates(mode, seed = "") {
  const words = USERNAME_WORDS;
  if (mode === "five") return [...words].filter((word) => word.length === 5);
  if (mode === "ten") {
    const result = [];
    for (const a of words) for (const b of words) {
      const candidate = a + b;
      if (candidate.length === 10) result.push(candidate);
    }
    return result;
  }
  const normalized = seed.toLowerCase().replace(/[^a-z0-9]/g, "");
  const base = normalized.slice(0, 20);
  if (!base) return [];
  return [.../* @__PURE__ */ new Set([
    base,
    base + "x",
    "the" + base,
    base + "hub",
    base + "world",
    "real" + base,
    base + "life",
    base + "zone"
  ])].filter((value) => value.length >= 5 && value.length <= 32);
}
async function usernameSearchStub(env, userId) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("username-search:" + userId));
  const id = Array.from(new Uint8Array(digest).slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return env.ROOMS.getByName(id);
}
async function sendUsernameMenu(env, chatId) {
  await telegramApi(env, "sendMessage", {
    chat_id: chatId,
    text: "\u0412\u044B\u0431\u0435\u0440\u0438 \u0444\u0438\u043B\u044C\u0442\u0440 \u043F\u043E\u0438\u0441\u043A\u0430 username:",
    reply_markup: { inline_keyboard: [
      [{ text: "5 \u0431\u0443\u043A\u0432", callback_data: "uname:five" }, { text: "10 \u0431\u0443\u043A\u0432", callback_data: "uname:ten" }],
      [{ text: "\u041F\u0435\u0440\u0435\u0432\u043E\u0434 \u0441\u043B\u043E\u0432", callback_data: "uname:word" }]
    ] }
  });
}
async function translateSearchWord(word) {
  const url = new URL("https://api.mymemory.translated.net/get");
  url.searchParams.set("q", word.slice(0, 100));
  url.searchParams.set("langpair", "ru|en");
  const response = await fetch(url.toString(), { headers: { "Accept": "application/json" } });
  if (!response.ok) throw new Error("TRANSLATION_UNAVAILABLE");
  const payload = await response.json();
  const translated = (payload.responseData?.translatedText ?? "").toLowerCase().replace(/[^a-z0-9 ]/g, " ").trim();
  if (!translated || translated.includes(" ") && translated.length > 60) throw new Error("TRANSLATION_EMPTY");
  return translated.split(/\s+/)[0].slice(0, 24);
}
async function findAvailableUsername(env, userId, mode, seed = "") {
  if (!env.USERNAME_CHECKER_URL) throw new Error("USERNAME_CHECKER_NOT_CONFIGURED");
  const stub = await usernameSearchStub(env, userId);
  const seen = new Set((await stub.getSeenUsernames(String(userId))).map((item) => item.toLowerCase()));
  const candidates = usernameCandidates(mode, seed);
  const unseen = candidates.filter((candidate) => !seen.has(candidate.toLowerCase()));
  for (const candidate of unseen.slice(0, 60)) {
    const response = await fetch(env.USERNAME_CHECKER_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: candidate })
    });
    if (!response.ok) throw new Error("USERNAME_CHECK_FAILED");
    const result = await response.json();
    if (result.available === true) {
      await stub.markUsernameSeen(String(userId), candidate);
      return candidate;
    }
  }
  return null;
}
async function handleUsernameCallback(env, callback) {
  await telegramApi(env, "answerCallbackQuery", { callback_query_id: callback.id });
  const chatId = callback.message?.chat.id;
  if (!chatId) return;
  const userId = callback.from.id;
  const data = callback.data ?? "";
  const stub = await usernameSearchStub(env, userId);
  if (data === "uname:menu") {
    await sendUsernameMenu(env, chatId);
    return;
  }
  if (data.startsWith("uname:")) {
    const mode = data.slice("uname:".length);
    if (!["five", "ten", "word"].includes(mode)) return;
    await stub.setUsernameSearchMode(String(userId), mode);
    if (mode === "word") {
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "\u041D\u0430\u043F\u0438\u0448\u0438 \u0441\u043B\u043E\u0432\u043E \u043D\u0430 \u0440\u0443\u0441\u0441\u043A\u043E\u043C \u2014 \u044F \u043F\u0435\u0440\u0435\u0432\u0435\u0434\u0443 \u0435\u0433\u043E \u0438 \u043F\u043E\u0434\u0431\u0435\u0440\u0443 \u0432\u0430\u0440\u0438\u0430\u043D\u0442\u044B username." });
      return;
    }
    await runUsernameSearch(env, chatId, userId, mode);
    return;
  }
  if (data === "uname:next") {
    const mode = await stub.getUsernameSearchMode(String(userId));
    if (!mode || mode === "word") {
      await sendUsernameMenu(env, chatId);
      return;
    }
    await runUsernameSearch(env, chatId, userId, mode);
  }
}
async function runUsernameSearch(env, chatId, userId, mode, seed = "") {
  try {
    const username = await findAvailableUsername(env, userId, mode, seed);
    if (!username) {
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "\u0412 \u044D\u0442\u043E\u0439 \u043F\u043E\u0434\u0431\u043E\u0440\u043A\u0435 \u0431\u043E\u043B\u044C\u0448\u0435 \u043D\u0435\u0442 \u043D\u043E\u0432\u044B\u0445 \u043F\u043E\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0451\u043D\u043D\u043E \u0441\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0445 username. \u0412\u044B\u0431\u0435\u0440\u0438 \u0434\u0440\u0443\u0433\u043E\u0439 \u0444\u0438\u043B\u044C\u0442\u0440.", reply_markup: { inline_keyboard: [[{ text: "\u0414\u0440\u0443\u0433\u043E\u0439 \u043F\u043E\u0438\u0441\u043A", callback_data: "uname:menu" }]] } });
      return;
    }
    await telegramApi(env, "sendMessage", {
      chat_id: chatId,
      text: "\u0421\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0439 username: @" + username,
      reply_markup: { inline_keyboard: [
        [{ text: "\u0421\u043A\u0438\u043D\u0443\u0442\u044C", url: "https://t.me/" + username }],
        [{ text: "\u0421\u043B\u0435\u0434\u0443\u044E\u0449\u0438\u0439", callback_data: "uname:next" }]
      ] }
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const text = message === "USERNAME_CHECKER_NOT_CONFIGURED" ? "\u0413\u0435\u043D\u0435\u0440\u0430\u0442\u043E\u0440 \u0433\u043E\u0442\u043E\u0432, \u043D\u043E \u0434\u043E\u0441\u0442\u043E\u0432\u0435\u0440\u043D\u0430\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u0434\u043E\u0441\u0442\u0443\u043F\u043D\u043E\u0441\u0442\u0438 Telegram \u0435\u0449\u0451 \u043D\u0435 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u0430. \u042F \u043D\u0435 \u0431\u0443\u0434\u0443 \u043F\u043E\u043A\u0430\u0437\u044B\u0432\u0430\u0442\u044C \u043D\u0435\u043F\u0440\u043E\u0432\u0435\u0440\u0435\u043D\u043D\u044B\u0435 \u0438\u043C\u0435\u043D\u0430 \u043A\u0430\u043A \u0441\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0435." : message === "TRANSLATION_UNAVAILABLE" || message === "TRANSLATION_EMPTY" ? "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043F\u0435\u0440\u0435\u0432\u0435\u0441\u0442\u0438 \u0441\u043B\u043E\u0432\u043E. \u041F\u043E\u043F\u0440\u043E\u0431\u0443\u0439 \u0434\u0440\u0443\u0433\u043E\u0435." : "\u041F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 username \u0432\u0440\u0435\u043C\u0435\u043D\u043D\u043E \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u0430. \u041F\u043E\u043F\u0440\u043E\u0431\u0443\u0439 \u043F\u043E\u0437\u0436\u0435.";
    await telegramApi(env, "sendMessage", { chat_id: chatId, text, reply_markup: { inline_keyboard: [[{ text: "\u041A \u0444\u0438\u043B\u044C\u0442\u0440\u0430\u043C", callback_data: "uname:menu" }]] } });
  }
}
async function requireGroupMember(env, groupId, userId) {
  const result = await telegramApi(env, "getChatMember", { chat_id: groupId, user_id: userId });
  const status = result.status;
  if (status === "left" || status === "kicked" || status === "restricted" && result.is_member !== true) {
    throw new Error("NOT_GROUP_MEMBER");
  }
}
function displayName(user) {
  const full = [user.first_name, user.last_name].filter(Boolean).join(" ").trim();
  return (full || (user.username ? "@" + user.username : "\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A")).slice(0, 80);
}
async function handleTelegramWebhook(request, env) {
  const supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token") ?? "";
  if (!env.TELEGRAM_WEBHOOK_SECRET || !safeEqual(supplied, env.TELEGRAM_WEBHOOK_SECRET)) {
    return json({ error: "Unauthorized" }, 401);
  }
  const update = await request.json();
  if (update.callback_query) {
    try {
      await handleUsernameCallback(env, update.callback_query);
    } catch (error) {
      console.error("Username callback failed", error);
    }
    return json({ ok: true });
  }
  const message = update.message;
  if (!message?.text || !message.from) return json({ ok: true });
  const command = message.text.trim().split(/\s+/)[0].split("@")[0].toLowerCase();
  if (message.chat.type === "private") {
    if (message.text.trim().startsWith("/start") || ["/search", "/\u043F\u043E\u0438\u0441\u043A"].includes(command)) {
      const greeting = [
        "\u041F\u0440\u0438\u0432\u0435\u0442! \u0417\u0434\u0435\u0441\u044C \u043C\u043E\u0436\u043D\u043E \u0438\u0441\u043A\u0430\u0442\u044C \u0441\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0435 Telegram username.",
        "",
        "\u0412\u044B\u0431\u0435\u0440\u0438 \u0444\u0438\u043B\u044C\u0442\u0440: 5 \u0431\u0443\u043A\u0432, 10 \u0431\u0443\u043A\u0432 \u0438\u043B\u0438 \u043F\u0435\u0440\u0435\u0432\u043E\u0434 \u0440\u0443\u0441\u0441\u043A\u043E\u0433\u043E \u0441\u043B\u043E\u0432\u0430.",
        "\u0422\u0430\u043A\u0436\u0435 \u0437\u0434\u0435\u0441\u044C \u043C\u043E\u0436\u043D\u043E \u0441\u043E\u0437\u0434\u0430\u0442\u044C \u0433\u043E\u043B\u043E\u0441\u043E\u0432\u0443\u044E \u043A\u043E\u043C\u043D\u0430\u0442\u0443: \u0434\u043E\u0431\u0430\u0432\u044C \u0431\u043E\u0442\u0430 \u0432 \u0433\u0440\u0443\u043F\u043F\u0443 \u0438 \u0438\u0441\u043F\u043E\u043B\u044C\u0437\u0443\u0439 /\u0441\u043E\u0437\u0434\u0430\u0442\u044C \u043A\u043E\u043C\u043D\u0430\u0442\u0443."
      ].join("\\n");
      await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: greeting, reply_markup: { inline_keyboard: [
        [{ text: "\u041F\u043E\u0438\u0441\u043A username", callback_data: "uname:menu" }],
        [{ text: "\u0414\u043E\u0431\u0430\u0432\u0438\u0442\u044C \u0431\u043E\u0442\u0430 \u0432 \u0433\u0440\u0443\u043F\u043F\u0443", url: "https://t.me/Znonkitelegabot?startgroup=true" }]
      ] } });
      return json({ ok: true });
    }
    const searchStub = await usernameSearchStub(env, message.from.id);
    const mode = await searchStub.getUsernameSearchMode(String(message.from.id));
    if (mode === "word") {
      try {
        const translated = await translateSearchWord(message.text.trim());
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "\u041F\u0435\u0440\u0435\u0432\u043E\u0434: " + translated + ". \u041F\u0440\u043E\u0432\u0435\u0440\u044F\u044E \u0432\u0430\u0440\u0438\u0430\u043D\u0442\u044B\u2026" });
        await runUsernameSearch(env, message.chat.id, message.from.id, "word", translated);
      } catch {
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043F\u0435\u0440\u0435\u0432\u0435\u0441\u0442\u0438 \u0441\u043B\u043E\u0432\u043E. \u041D\u0430\u043F\u0438\u0448\u0438 \u0434\u0440\u0443\u0433\u043E\u0435 \u0438\u043B\u0438 \u0432\u044B\u0431\u0435\u0440\u0438 \u0444\u0438\u043B\u044C\u0442\u0440 \u0437\u0430\u043D\u043E\u0432\u043E." });
      }
      return json({ ok: true });
    }
    return json({ ok: true });
  }
  if (false) {
    if (!["/start", "/search", "/\u043F\u043E\u0438\u0441\u043A"].includes(command)) return json({ ok: true });
    const greeting = [
      "\u{1F44B} \u041F\u0440\u0438\u0432\u0435\u0442! \u042F \u043F\u043E\u043C\u043E\u0433\u0443 \u0441\u043E\u0437\u0434\u0430\u0442\u044C \u0433\u043E\u043B\u043E\u0441\u043E\u0432\u0443\u044E \u0438\u043B\u0438 \u0432\u0438\u0434\u0435\u043E\u043A\u043E\u043C\u043D\u0430\u0442\u0443 \u043F\u0440\u044F\u043C\u043E \u0432 Telegram.",
      "",
      "\u0427\u0442\u043E\u0431\u044B \u043D\u0430\u0447\u0430\u0442\u044C:",
      "\u2014 \u0414\u043E\u0431\u0430\u0432\u044C \u043C\u0435\u043D\u044F \u0432 \u0441\u0432\u043E\u044E \u0433\u0440\u0443\u043F\u043F\u0443.",
      "\u2014 \u0412\u044B\u0434\u0430\u0439 \u043C\u043D\u0435 \u043F\u0440\u0430\u0432\u0430 \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u0430 \u2014 \u043E\u043D\u0438 \u043D\u0443\u0436\u043D\u044B \u0434\u043B\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438 \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432 \u0438 \u043F\u0443\u0431\u043B\u0438\u043A\u0430\u0446\u0438\u0438 \u043A\u043E\u043C\u043D\u0430\u0442\u044B.",
      "\u2014 \u041D\u0430\u043F\u0438\u0448\u0438 \u0432 \u0433\u0440\u0443\u043F\u043F\u0435 /create@Znonkitelegabot.",
      "",
      "\u042F \u043E\u0442\u043F\u0440\u0430\u0432\u043B\u044E \u0432 \u0433\u0440\u0443\u043F\u043F\u0443 \u043A\u043D\u043E\u043F\u043A\u0443 \u0434\u043B\u044F \u0432\u0445\u043E\u0434\u0430. \u0412 \u043A\u043E\u043C\u043D\u0430\u0442\u0435 \u0441\u043C\u043E\u0433\u0443\u0442 \u043E\u0431\u0449\u0430\u0442\u044C\u0441\u044F \u0434\u043E 4 \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432 \u043E\u0434\u043D\u043E\u0432\u0440\u0435\u043C\u0435\u043D\u043D\u043E.",
      "",
      "\u0414\u043B\u044F \u043F\u043E\u0438\u0441\u043A\u0430 \u0441\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0445 username \u0438\u0441\u043F\u043E\u043B\u044C\u0437\u0443\u0439 \u043A\u043D\u043E\u043F\u043A\u0438 \u043D\u0438\u0436\u0435."
    ].join("\n");
    try {
      const bot = await telegramApi(env, "getMe", {});
      const keyboard = {
        inline_keyboard: [
          [
            { text: "\u041F\u043E\u0438\u0441\u043A username", web_app: { url: "https://telegram-voice-rooms.pages.dev/username-search.html" } },
            { text: "\u0424\u0438\u043B\u044C\u0442\u0440\u044B", web_app: { url: "https://telegram-voice-rooms.pages.dev/username-search.html?tab=filters" } }
          ],
          ...bot.username ? [[{ text: "\u0414\u043E\u0431\u0430\u0432\u0438\u0442\u044C \u0431\u043E\u0442\u0430 \u0432 \u0433\u0440\u0443\u043F\u043F\u0443", url: "https://t.me/" + bot.username + "?startgroup=true" }]] : []
        ]
      };
      await telegramApi(env, "sendMessage", {
        chat_id: message.chat.id,
        text: greeting,
        reply_markup: keyboard
      });
    } catch (error) {
      console.error("Could not send private start greeting", error);
      return json({ ok: false, error: "Could not send start message" }, 500);
    }
    return json({ ok: true });
  }
  if (!["group", "supergroup"].includes(message.chat.type)) return json({ ok: true });
  if (!["/\u0441\u043E\u0437\u0434\u0430\u0442\u044C", "/create_room", "/create"].includes(command)) return json({ ok: true });
  if (command === "/\u0441\u043E\u0437\u0434\u0430\u0442\u044C" && !/^\/создать(?:@\w+)?\s+комнату\b/i.test(message.text.trim())) {
    return json({ ok: true });
  }
  const roomId = crypto.randomUUID().replace(/-/g, "");
  const livekitRoomName = "voice_" + roomId;
  const name = displayName(message.from);
  const stub = env.ROOMS.getByName(roomId);
  try {
    await stub.createRoom({
      roomId,
      groupId: String(message.chat.id),
      creatorId: String(message.from.id),
      creatorName: name,
      livekitRoomName
    });
    await createRoomOnLiveKit(env.LIVEKIT_URL, env.LIVEKIT_API_KEY, env.LIVEKIT_API_SECRET, livekitRoomName);
    const launchUrl = new URL(env.MINI_APP_URL);
    launchUrl.searchParams.set("startapp", "vr_" + roomId);
    const sent = await telegramApi(env, "sendMessage", {
      chat_id: message.chat.id,
      text: "\u0413\u043E\u043B\u043E\u0441\u043E\u0432\u0430\u044F \u043A\u043E\u043C\u043D\u0430\u0442\u0430 \u0430\u043A\u0442\u0438\u0432\u043D\u0430 \u2014 \u043C\u043E\u0436\u043D\u043E \u043F\u0440\u0438\u0441\u043E\u0435\u0434\u0438\u043D\u0438\u0442\u044C\u0441\u044F\n\u0421\u043E\u0437\u0434\u0430\u0442\u0435\u043B\u044C: " + name + "\n\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432: 0/4",
      reply_to_message_id: message.message_id,
      reply_markup: {
        inline_keyboard: [[{ text: "\u041F\u0435\u0440\u0435\u0439\u0442\u0438 \u0432 \u043A\u043E\u043C\u043D\u0430\u0442\u0443", url: launchUrl.toString() }]]
      }
    });
    await stub.setTelegramMessageId(sent.message_id);
  } catch (error) {
    await stub.leave(String(message.from.id)).catch(() => void 0);
    return json({ ok: false, error: error instanceof Error ? error.message : "Room creation failed" }, 500);
  }
  return json({ ok: true });
}
async function updateGroupCard(env, snapshot) {
  if (!snapshot.room.telegramMessageId) return;
  const closed = snapshot.room.status === "closed";
  const text = closed ? "\u0413\u043E\u043B\u043E\u0441\u043E\u0432\u0430\u044F \u043A\u043E\u043C\u043D\u0430\u0442\u0430 \u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043D\u0430" : "\u0413\u043E\u043B\u043E\u0441\u043E\u0432\u0430\u044F \u043A\u043E\u043C\u043D\u0430\u0442\u0430 \u0430\u043A\u0442\u0438\u0432\u043D\u0430 \u2014 \u043C\u043E\u0436\u043D\u043E \u043F\u0440\u0438\u0441\u043E\u0435\u0434\u0438\u043D\u0438\u0442\u044C\u0441\u044F\n\u0421\u043E\u0437\u0434\u0430\u0442\u0435\u043B\u044C: " + snapshot.room.creatorName + "\n\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432: " + snapshot.participants.length + "/4";
  const replyMarkup = closed ? { inline_keyboard: [] } : (() => {
    const launchUrl = new URL(env.MINI_APP_URL);
    launchUrl.searchParams.set("startapp", "vr_" + snapshot.room.roomId);
    return { inline_keyboard: [[{ text: "\u041F\u0435\u0440\u0435\u0439\u0442\u0438 \u0432 \u043A\u043E\u043C\u043D\u0430\u0442\u0443", url: launchUrl.toString() }]] };
  })();
  await telegramApi(env, "editMessageText", {
    chat_id: snapshot.room.groupId,
    message_id: snapshot.room.telegramMessageId,
    text,
    reply_markup: replyMarkup
  }).catch(() => void 0);
}
function roomStub(env, roomId) {
  if (!/^[a-f0-9]{32}$/.test(roomId)) throw new Error("INVALID_ROOM_ID");
  return env.ROOMS.getByName(roomId);
}
async function handleRoomRequest(request, env, roomId, action) {
  let stub;
  let snapshot;
  try {
    stub = roomStub(env, roomId);
    snapshot = await stub.getSnapshot();
  } catch {
    return apiJson(request, env, { error: "Room not found" }, 404);
  }
  let userId;
  let name = "\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A";
  if (action === "join") {
    let auth;
    try {
      auth = await authenticate(request, env);
    } catch (error) {
      return apiJson(request, env, { error: error instanceof Error ? error.message : "Unauthorized" }, 401);
    }
    if (auth.startParam !== "vr_" + roomId) {
      return apiJson(request, env, { error: "Open this room using its button in the Telegram group" }, 403);
    }
    try {
      await requireGroupMember(env, snapshot.room.groupId, auth.user.id);
    } catch (error) {
      const status = error instanceof Error && error.message === "NOT_GROUP_MEMBER" ? 403 : 502;
      return apiJson(request, env, {
        error: status === 403 ? "You are not a member of the group that created this room" : "Could not verify group membership"
      }, status);
    }
    userId = String(auth.user.id);
    name = displayName(auth.user);
  } else {
    try {
      const session = await verifyRoomSessionToken(
        request.headers.get("X-Room-Session") ?? "",
        env.ROOM_SESSION_SECRET,
        roomId
      );
      userId = session.userId;
    } catch (error) {
      return apiJson(request, env, { error: error instanceof Error ? error.message : "Unauthorized" }, 401);
    }
  }
  try {
    if (action === "join") {
      let joined = false;
      try {
        const auth = await authenticate(request, env);
        snapshot = await stub.join({
          userId,
          displayName: name,
          username: auth.user.username,
          photoUrl: auth.user.photo_url
        });
        joined = true;
        const token = await createParticipantToken(
          env.LIVEKIT_API_KEY,
          env.LIVEKIT_API_SECRET,
          snapshot.room.livekitRoomName,
          userId,
          name
        );
        const sessionToken = await createRoomSessionToken(env.ROOM_SESSION_SECRET, roomId, userId);
        await updateGroupCard(env, snapshot);
        return apiJson(request, env, {
          token,
          sessionToken,
          serverUrl: env.LIVEKIT_URL,
          roomId,
          roomName: snapshot.room.livekitRoomName,
          participants: snapshot.participants,
          capacity: 4,
          canKick: userId === snapshot.room.creatorId
        });
      } catch (error) {
        if (joined) {
          await removeParticipantFromLiveKit(
            env.LIVEKIT_URL,
            env.LIVEKIT_API_KEY,
            env.LIVEKIT_API_SECRET,
            snapshot.room.livekitRoomName,
            userId
          ).catch(() => void 0);
          const result = await stub.leave(userId).catch(() => null);
          if (result) await updateGroupCard(env, result.snapshot);
        }
        throw error;
      }
    }
    if (action === "kick") {
      const body = await request.json().catch(() => ({}));
      const targetUserId = typeof body.targetUserId === "string" ? body.targetUserId : "";
      if (!/^\d{1,20}$/.test(targetUserId)) {
        return apiJson(request, env, { error: "INVALID_TARGET" }, 400);
      }
      const result = await stub.kick(userId, targetUserId);
      try {
        await removeParticipantFromLiveKit(
          env.LIVEKIT_URL,
          env.LIVEKIT_API_KEY,
          env.LIVEKIT_API_SECRET,
          snapshot.room.livekitRoomName,
          targetUserId
        );
      } catch (error) {
        console.error("LiveKit participant removal failed during kick", targetUserId, error);
      }
      await updateGroupCard(env, result.snapshot);
      return apiJson(request, env, {
        ok: true,
        closed: result.closed,
        participants: result.snapshot.participants
      });
    }
    if (action === "heartbeat") {
      const body = await request.json().catch(() => ({}));
      snapshot = await stub.heartbeat(userId, body.micEnabled === true);
      return apiJson(request, env, { ok: true, participants: snapshot.participants });
    }
    if (action === "leave") {
      const liveKitRemoval = await removeParticipantFromLiveKit(
        env.LIVEKIT_URL,
        env.LIVEKIT_API_KEY,
        env.LIVEKIT_API_SECRET,
        snapshot.room.livekitRoomName,
        userId
      ).then(() => null).catch((error) => error);
      const result = await stub.leave(userId);
      await updateGroupCard(env, result.snapshot);
      if (liveKitRemoval) {
        console.error("LiveKit participant removal failed during leave", userId, liveKitRemoval);
      }
      return apiJson(request, env, { ok: true, closed: result.closed, participants: result.snapshot.participants });
    }
    return apiJson(request, env, { error: "Not found" }, 404);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Request failed";
    if (message === "ROOM_FULL") return apiJson(request, env, { error: "ROOM_FULL", message: "\u0412 \u043A\u043E\u043C\u043D\u0430\u0442\u0435 \u0443\u0436\u0435 4 \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u0430" }, 409);
    if (message === "PARTICIPANT_CLEANUP") return apiJson(request, env, { error: "PARTICIPANT_CLEANUP", message: "\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A \u0435\u0449\u0451 \u043E\u0442\u043A\u043B\u044E\u0447\u0430\u0435\u0442\u0441\u044F, \u043F\u043E\u043F\u0440\u043E\u0431\u0443\u0439\u0442\u0435 \u0432\u043E\u0439\u0442\u0438 \u0447\u0435\u0440\u0435\u0437 \u043D\u0435\u0441\u043A\u043E\u043B\u044C\u043A\u043E \u0441\u0435\u043A\u0443\u043D\u0434" }, 409);
    if (message === "ROOM_CLOSED") return apiJson(request, env, { error: "ROOM_CLOSED", message: "\u041A\u043E\u043C\u043D\u0430\u0442\u0430 \u0443\u0436\u0435 \u0437\u0430\u043A\u0440\u044B\u0442\u0430" }, 410);
    if (message === "NOT_IN_ROOM") return apiJson(request, env, { error: "NOT_IN_ROOM" }, 409);
    if (message === "ROOM_BANNED") return apiJson(request, env, { error: "ROOM_BANNED" }, 403);
    if (message === "FORBIDDEN") return apiJson(request, env, { error: "FORBIDDEN" }, 403);
    return apiJson(request, env, { error: message }, 500);
  }
}
var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      const origin = request.headers.get("Origin");
      const allowedOrigins = new Set([env.APP_ORIGIN, "https://telegram-voice-rooms.pages.dev"].filter(Boolean));
      if (origin && !allowedOrigins.has(origin)) return json({ error: "Origin not allowed" }, 403);
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (request.method === "POST" && url.pathname === "/telegram/webhook") {
      return handleTelegramWebhook(request, env);
    }
    if (url.pathname === "/api/username/session" && ["GET", "POST", "DELETE"].includes(request.method)) {
      return handleUsernameStorage(request, env);
    }
    if (request.method === "GET" && url.pathname === "/api/username/config") {
      return handleUsernameConfig(request, env);
    }
    const match = url.pathname.match(/^\/api\/rooms\/([a-f0-9]{32})\/(join|heartbeat|leave|kick)$/);
    if (match && request.method === "POST") {
      return handleRoomRequest(request, env, match[1], match[2]);
    }
    if (request.method === "GET" && url.pathname === "/setup/webhook") {
      const commands = await telegramApi(env, "setMyCommands", {
        commands: [
          { command: "create", description: "\u0421\u043E\u0437\u0434\u0430\u0442\u044C \u0433\u043E\u043B\u043E\u0441\u043E\u0432\u0443\u044E \u043A\u043E\u043C\u043D\u0430\u0442\u0443" },
          { command: "search", description: "\u041F\u043E\u0438\u0441\u043A \u0441\u0432\u043E\u0431\u043E\u0434\u043D\u044B\u0445 username" }
        ]
      });
      const webhookUrl = new URL("/telegram/webhook", request.url).toString();
      const webhook = await telegramApi(env, "setWebhook", {
        url: webhookUrl,
        secret_token: env.TELEGRAM_WEBHOOK_SECRET,
        allowed_updates: ["message"]
      });
      return json({ ok: true, commands, webhook });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "telegram-voice-rooms" });
    }
    return json({ error: "Not found" }, 404);
  }
};
export {
  RoomCoordinator,
  index_default as default
};
