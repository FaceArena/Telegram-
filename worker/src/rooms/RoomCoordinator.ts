import { DurableObject } from "cloudflare:workers";
import { removeParticipantFromLiveKit } from "../livekit/jwt";
import { authorizeTelegramByQr, checkTelegramUsernames, decryptTelegramSession, encryptTelegramSession } from "../username/telegram";

export interface RoomParticipant extends Record<string, string | number | null | ArrayBuffer> {
  userId: string;
  displayName: string;
  username: string | null;
  photoUrl: string | null;
  joinedAt: number;
  lastSeen: number;
  micEnabled: number;
}

export interface RoomRecord extends Record<string, string | number | null | ArrayBuffer> {
  roomId: string;
  groupId: string;
  creatorId: string;
  creatorName: string;
  createdAt: number;
  status: "active" | "closed";
  livekitRoomName: string;
  telegramMessageId: number | null;
}

export interface RoomSnapshot {
  room: RoomRecord;
  participants: RoomParticipant[];
  capacity: number;
}

export interface RoomEnv {
  BOT_TOKEN: string;
  LIVEKIT_URL: string;
  LIVEKIT_API_KEY: string;
  LIVEKIT_API_SECRET: string;
  MINI_APP_URL: string;
  TELEGRAM_API_ID: string;
  TELEGRAM_API_HASH: string;
}

export class RoomCoordinator extends DurableObject<RoomEnv> {
  private readonly roomEnv: RoomEnv;
  private usernameAuthStatus: { status: string; qrUrl?: string; expires?: number; hint?: string; error?: string } = { status: "not_started" };
  private usernameAuthTask?: Promise<void>;
  private pendingUsernamePassword?: (password: string) => void;
  private usernameCheckQueue: Promise<unknown> = Promise.resolve();

  constructor(ctx: DurableObjectState, env: RoomEnv) {
    super(ctx, env);
    this.roomEnv = env;
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS room (room_id TEXT PRIMARY KEY, group_id TEXT NOT NULL, creator_id TEXT NOT NULL, creator_name TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT NOT NULL, livekit_room_name TEXT NOT NULL, telegram_message_id INTEGER)",
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS participants (user_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, username TEXT, photo_url TEXT, joined_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, revoking INTEGER NOT NULL DEFAULT 0, mic_enabled INTEGER NOT NULL DEFAULT 0)",
      );
      try { this.ctx.storage.sql.exec("ALTER TABLE participants ADD COLUMN photo_url TEXT"); } catch { /* Column already exists */ }
      try { this.ctx.storage.sql.exec("ALTER TABLE participants ADD COLUMN mic_enabled INTEGER NOT NULL DEFAULT 0"); } catch { /* Column already exists */ }
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS banned_participants (user_id TEXT PRIMARY KEY, banned_at INTEGER NOT NULL)",
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_session_values (storage_key TEXT PRIMARY KEY, encrypted_value TEXT NOT NULL, updated_at INTEGER NOT NULL)",
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_search_state (user_id TEXT PRIMARY KEY, mode TEXT NOT NULL, updated_at INTEGER NOT NULL)",
      );
      this.ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS username_search_seen (user_id TEXT NOT NULL, username TEXT NOT NULL, shown_at INTEGER NOT NULL, PRIMARY KEY(user_id, username))",
      );
    });
  }

  async getUsernameSessionValue(key: string): Promise<string | null> {
    const row = this.ctx.storage.sql.exec<{ encryptedValue: string }>(
      "SELECT encrypted_value AS encryptedValue FROM username_session_values WHERE storage_key = ?",
      key,
    ).toArray()[0];
    return row?.encryptedValue ?? null;
  }

  async setUsernameSessionValue(key: string, encryptedValue: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT INTO username_session_values (storage_key, encrypted_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(storage_key) DO UPDATE SET encrypted_value = excluded.encrypted_value, updated_at = excluded.updated_at",
      key,
      encryptedValue,
      Date.now(),
    );
  }

  async deleteUsernameSessionValues(key?: string): Promise<void> {
    if (key) {
      this.ctx.storage.sql.exec("DELETE FROM username_session_values WHERE storage_key = ?", key);
    } else {
      this.ctx.storage.sql.exec("DELETE FROM username_session_values");
    }
  }

  async startUsernameQrAuthorization(): Promise<{ status: string }> {
    if (this.usernameAuthTask) return { status: this.usernameAuthStatus.status };
    const existing = await this.getUsernameSessionValue("telegram_service");
    if (existing) return { status: "session_exists" };

    this.usernameAuthStatus = { status: "connecting" };
    this.usernameAuthTask = authorizeTelegramByQr(
      this.roomEnv.TELEGRAM_API_ID,
      this.roomEnv.TELEGRAM_API_HASH,
      async (qr) => {
        this.usernameAuthStatus = { status: "waiting_qr", qrUrl: qr.url, expires: qr.expires };
      },
      async (hint) => {
        this.usernameAuthStatus = { status: "password_required", hint: hint ?? "" };
        return await new Promise<string>((resolve) => { this.pendingUsernamePassword = resolve; });
      },
    ).then(async (session) => {
      const encrypted = await encryptTelegramSession(session, this.roomEnv.TELEGRAM_API_HASH);
      await this.setUsernameSessionValue("telegram_service", encrypted);
      this.usernameAuthStatus = { status: "authorized" };
    }).catch((error) => {
      this.usernameAuthStatus = {
        status: "error",
        error: error instanceof Error ? error.message : "TELEGRAM_AUTH_FAILED",
      };
    }).finally(() => {
      this.pendingUsernamePassword = undefined;
      this.usernameAuthTask = undefined;
    });
    return { status: this.usernameAuthStatus.status };
  }

  getUsernameQrAuthorizationStatus(): { status: string; qrUrl?: string; expires?: number; hint?: string; error?: string } {
    return { ...this.usernameAuthStatus };
  }

  submitUsernameTwoFactorPassword(password: string): void {
    if (!this.pendingUsernamePassword || !password) throw new Error("TWO_FACTOR_NOT_REQUESTED");
    const resolve = this.pendingUsernamePassword;
    this.pendingUsernamePassword = undefined;
    resolve(password);
  }

  async checkTelegramUsernames(candidates: string[]): Promise<string | null> {
    const run = this.usernameCheckQueue.then(async () => {
      const encrypted = await this.getUsernameSessionValue("telegram_service");
      if (!encrypted) throw new Error("TELEGRAM_SESSION_NOT_AUTHORIZED");
      const session = await decryptTelegramSession(encrypted, this.roomEnv.TELEGRAM_API_HASH);
      return checkTelegramUsernames(
        session,
        this.roomEnv.TELEGRAM_API_ID,
        this.roomEnv.TELEGRAM_API_HASH,
        candidates,
      );
    });
    this.usernameCheckQueue = run.then(() => undefined, () => undefined);
    return run;
  }


  async getUsernameSearchMode(userId: string): Promise<string | null> {
    const row = this.ctx.storage.sql.exec<{ mode: string }>(
      "SELECT mode FROM username_search_state WHERE user_id = ?", userId,
    ).toArray()[0];
    return row?.mode ?? null;
  }

  async setUsernameSearchMode(userId: string, mode: string | null): Promise<void> {
    if (mode === null) {
      this.ctx.storage.sql.exec("DELETE FROM username_search_state WHERE user_id = ?", userId);
      return;
    }
    this.ctx.storage.sql.exec(
      "INSERT INTO username_search_state (user_id, mode, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
      userId, mode, Date.now(),
    );
  }

  async getSeenUsernames(userId: string): Promise<string[]> {
    return this.ctx.storage.sql.exec<{ username: string }>(
      "SELECT username FROM username_search_seen WHERE user_id = ? ORDER BY shown_at DESC LIMIT 5000",
      userId,
    ).toArray().map((row) => row.username);
  }

  async markUsernameSeen(userId: string, username: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT INTO username_search_seen (user_id, username, shown_at) VALUES (?, ?, ?) ON CONFLICT(user_id, username) DO NOTHING",
      userId, username.toLowerCase(), Date.now(),
    );
  }

  async createRoom(input: {
    roomId: string;
    groupId: string;
    creatorId: string;
    creatorName: string;
    livekitRoomName: string;
  }): Promise<RoomRecord> {
    const existing = this.ctx.storage.sql.exec<RoomRecord>(
      "SELECT room_id AS roomId, group_id AS groupId, creator_id AS creatorId FROM room LIMIT 1",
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
      input.livekitRoomName,
    );
    return (await this.getSnapshot()).room;
  }

  async setTelegramMessageId(messageId: number): Promise<void> {
    this.ctx.storage.sql.exec("UPDATE room SET telegram_message_id = ? WHERE room_id IS NOT NULL", messageId);
  }

  getSnapshot(): RoomSnapshot {
    const rows = this.ctx.storage.sql.exec<RoomRecord>(
      "SELECT room_id AS roomId, group_id AS groupId, creator_id AS creatorId, creator_name AS creatorName, created_at AS createdAt, status, livekit_room_name AS livekitRoomName, telegram_message_id AS telegramMessageId FROM room LIMIT 1",
    ).toArray();
    if (!rows.length) throw new Error("Room not found");
    const participants = this.ctx.storage.sql.exec<RoomParticipant>(
      "SELECT user_id AS userId, display_name AS displayName, username, photo_url AS photoUrl, joined_at AS joinedAt, last_seen AS lastSeen, mic_enabled AS micEnabled FROM participants ORDER BY joined_at ASC",
    ).toArray();
    return { room: rows[0], participants, capacity: 4 };
  }

  async join(input: { userId: string; displayName: string; username?: string; photoUrl?: string }): Promise<RoomSnapshot> {
    const snapshot = this.getSnapshot();
    if (snapshot.room.status !== "active") throw new Error("ROOM_CLOSED");

    const banned = this.ctx.storage.sql.exec<{ userId: string }>(
      "SELECT user_id AS userId FROM banned_participants WHERE user_id = ?",
      input.userId,
    ).toArray();
    if (banned.length) throw new Error("ROOM_BANNED");

    const now = Date.now();
    const existing = this.ctx.storage.sql.exec<{ userId: string; revoking: number }>(
      "SELECT user_id AS userId, revoking FROM participants WHERE user_id = ?",
      input.userId,
    ).toArray();

    if (existing.length && existing[0].revoking === 1) throw new Error("PARTICIPANT_CLEANUP");

    const count = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants",
    ).one().count;

    if (!existing.length && count >= 4) throw new Error("ROOM_FULL");

    this.ctx.storage.sql.exec(
      "INSERT INTO participants (user_id, display_name, username, photo_url, joined_at, last_seen, revoking, mic_enabled) VALUES (?, ?, ?, ?, ?, ?, 0, 0) ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, username = excluded.username, photo_url = excluded.photo_url, last_seen = excluded.last_seen, mic_enabled = 0",
      input.userId,
      input.displayName,
      input.username ?? null,
      input.photoUrl ?? null,
      now,
      now,
    );
    const pendingRevocations = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1",
    ).one().count;
    await this.ctx.storage.setAlarm(now + (pendingRevocations > 0 ? 30_000 : 120_000));
    return this.getSnapshot();
  }

  async heartbeat(userId: string, micEnabled: boolean): Promise<RoomSnapshot> {
    const banned = this.ctx.storage.sql.exec<{ userId: string }>(
      "SELECT user_id AS userId FROM banned_participants WHERE user_id = ?",
      userId,
    ).toArray();
    if (banned.length) throw new Error("ROOM_BANNED");
    const now = Date.now();
    const result = this.ctx.storage.sql.exec(
      "UPDATE participants SET last_seen = ?, mic_enabled = ? WHERE user_id = ? AND revoking = 0",
      now,
      micEnabled ? 1 : 0,
      userId,
    );
    if (result.rowsWritten === 0) throw new Error("NOT_IN_ROOM");
    const pendingRevocations = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1",
    ).one().count;
    await this.ctx.storage.setAlarm(now + (pendingRevocations > 0 ? 30_000 : 120_000));
    return this.getSnapshot();
  }

  async kick(actorId: string, targetUserId: string): Promise<{ closed: boolean; snapshot: RoomSnapshot }> {
    const room = this.ctx.storage.sql.exec<{ creatorId: string; status: string }>(
      "SELECT creator_id AS creatorId, status FROM room LIMIT 1",
    ).toArray()[0];
    if (!room || room.status !== "active") throw new Error("ROOM_CLOSED");
    if (actorId !== room.creatorId || targetUserId === room.creatorId) throw new Error("FORBIDDEN");
    const actor = this.ctx.storage.sql.exec<{ userId: string }>(
      "SELECT user_id AS userId FROM participants WHERE user_id = ? AND revoking = 0",
      actorId,
    ).toArray();
    if (!actor.length) throw new Error("NOT_IN_ROOM");

    this.ctx.storage.sql.exec(
      "INSERT INTO banned_participants (user_id, banned_at) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING",
      targetUserId,
      Date.now(),
    );
    this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", targetUserId);
    const count = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants",
    ).one().count;
    let closed = false;
    if (count === 0) {
      this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
      await this.ctx.storage.setAlarm(Date.now() + 24 * 60 * 60 * 1000);
      closed = true;
    } else {
      const pendingRevocations = this.ctx.storage.sql.exec<{ count: number }>(
        "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1",
      ).one().count;
      await this.ctx.storage.setAlarm(Date.now() + (pendingRevocations > 0 ? 30_000 : 120_000));
    }
    return { closed, snapshot: this.getSnapshot() };
  }

  async leave(userId: string): Promise<{ closed: boolean; snapshot: RoomSnapshot }> {
    this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", userId);
    const count = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants",
    ).one().count;
    let closed = false;
    if (count === 0) {
      this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
      await this.ctx.storage.setAlarm(Date.now() + 24 * 60 * 60 * 1000);
      closed = true;
    } else {
      const pendingRevocations = this.ctx.storage.sql.exec<{ count: number }>(
        "SELECT COUNT(*) AS count FROM participants WHERE revoking = 1",
      ).one().count;
      await this.ctx.storage.setAlarm(Date.now() + (pendingRevocations > 0 ? 30_000 : 120_000));
    }
    return { closed, snapshot: this.getSnapshot() };
  }

  async alarm(): Promise<void> {
    const roomState = this.ctx.storage.sql.exec<{ status: string }>(
      "SELECT status FROM room LIMIT 1",
    ).toArray()[0];
    if (roomState?.status === "closed") {
      await this.ctx.storage.deleteAll();
      return;
    }

    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE participants SET revoking = 1 WHERE last_seen < ? AND revoking = 0",
      now - 300_000,
    );
    const stale = this.ctx.storage.sql.exec<{ userId: string; lastSeen: number }>(
      "SELECT user_id AS userId, last_seen AS lastSeen FROM participants WHERE revoking = 1",
    ).toArray();

    let revocationFailed = false;
    for (const participant of stale) {
      try {
        const room = this.ctx.storage.sql.exec<{ livekitRoomName: string }>(
          "SELECT livekit_room_name AS livekitRoomName FROM room LIMIT 1",
        ).one();
        await removeParticipantFromLiveKit(
          this.roomEnv.LIVEKIT_URL,
          this.roomEnv.LIVEKIT_API_KEY,
          this.roomEnv.LIVEKIT_API_SECRET,
          room.livekitRoomName,
          participant.userId,
        );
        this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", participant.userId);
      } catch (error) {
        // A participant with an expired heartbeat is already considered gone.
        // LiveKit may report that the participant/room is missing; never let
        // that prevent the room record from being cleaned up.
        console.error("LiveKit stale participant cleanup failed", participant.userId, error);
      }
      this.ctx.storage.sql.exec("DELETE FROM participants WHERE user_id = ?", participant.userId);
    }

    const count = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM participants",
    ).one().count;

    const room = this.ctx.storage.sql.exec<{
      groupId: string;
      creatorName: string;
      telegramMessageId: number | null;
    }>(
      "SELECT group_id AS groupId, creator_name AS creatorName, telegram_message_id AS telegramMessageId FROM room LIMIT 1",
    ).toArray()[0];

    if (count > 0) {
      await this.ctx.storage.setAlarm(now + (revocationFailed ? 30_000 : 120_000));
      if (room?.telegramMessageId) {
        await fetch("https://api.telegram.org/bot" + this.roomEnv.BOT_TOKEN + "/editMessageText", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: room.groupId,
            message_id: room.telegramMessageId,
            text: "Голосовая комната активна — можно присоединиться\nСоздатель: " + room.creatorName + "\nУчастников: " + count + "/4",
            reply_markup: {
              inline_keyboard: [[{
                text: "Перейти в комнату",
                url: (() => {
                  const launchUrl = new URL(this.roomEnv.MINI_APP_URL);
                  const roomId = this.ctx.storage.sql.exec<{ roomId: string }>("SELECT room_id AS roomId FROM room LIMIT 1").one().roomId;
                  launchUrl.searchParams.set("startapp", "vr_" + roomId);
                  return launchUrl.toString();
                })(),
              }]],
            },
          }),
        }).catch(() => undefined);
      }
      return;
    }

    this.ctx.storage.sql.exec("UPDATE room SET status = 'closed'");
    await this.ctx.storage.setAlarm(now + 24 * 60 * 60 * 1000);
    if (room?.telegramMessageId) {
      await fetch("https://api.telegram.org/bot" + this.roomEnv.BOT_TOKEN + "/editMessageText", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: room.groupId,
          message_id: room.telegramMessageId,
          text: "Голосовая комната завершена",
            reply_markup: { inline_keyboard: [] },
        }),
      }).catch(() => undefined);
    }
  }
}
