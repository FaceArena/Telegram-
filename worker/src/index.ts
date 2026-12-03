import { RoomCoordinator } from "./rooms/RoomCoordinator";
import { verifyTelegramInitData } from "./security/telegram";
import { createParticipantToken, createRoomOnLiveKit, removeParticipantFromLiveKit } from "./livekit/jwt";
import { createRoomSessionToken, verifyRoomSessionToken } from "./security/session";

export interface Env {
  ROOMS: DurableObjectNamespace<RoomCoordinator>;
  BOT_TOKEN: string;
  MINI_APP_URL: string;
  TELEGRAM_WEBHOOK_SECRET: string;
  ROOM_SESSION_SECRET: string;
  LIVEKIT_URL: string;
  LIVEKIT_API_KEY: string;
  LIVEKIT_API_SECRET: string;
  APP_ORIGIN: string;
  TELEGRAM_API_ID?: string;
  TELEGRAM_API_HASH?: string;
  USERNAME_CHECKER_URL?: string;
}

interface TelegramUpdate {
  callback_query?: {
    id: string;
    data?: string;
    from: { id: number; first_name?: string };
    message?: { chat: { id: number; type: string }; message_id: number };
  };
  message?: {
    message_id: number;
    text?: string;
    chat: { id: number; type: string; title?: string };
    from?: { id: number; first_name?: string; last_name?: string; username?: string };
  };
}

function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

function corsHeaders(request: Request, env: Env): Headers {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "Vary": "Origin",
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

function apiJson(request: Request, env: Env, data: unknown, status = 200): Response {
  return Response.json(data, { status, headers: corsHeaders(request, env) });
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function telegramApi(env: Env, method: string, body: Record<string, unknown>): Promise<any> {
  const response = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json() as { ok?: boolean; result?: any; description?: string };
  if (!response.ok || !result.ok) {
    throw new Error("Telegram API " + method + " failed: " + (result.description ?? response.status));
  }
  return result.result;
}

async function authenticate(request: Request, env: Env) {
  const raw = request.headers.get("X-Telegram-Init-Data") ?? "";
  return verifyTelegramInitData(raw, env.BOT_TOKEN);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replaceAll("+", "-").replaceAll("/", "_");
}

function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function usernameSessionKey(env: Env, userId: number): Promise<ArrayBuffer> {
  if (!env.BOT_TOKEN) throw new Error("Session encryption is not configured");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.BOT_TOKEN),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const derived = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode("telegram-username-session:v1:" + userId),
  );
  return derived;
}

async function encryptUsernameSession(value: string, env: Env, userId: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", await usernameSessionKey(env, userId), { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(value));
  const packed = new Uint8Array(iv.length + encrypted.byteLength);
  packed.set(iv, 0);
  packed.set(new Uint8Array(encrypted), iv.length);
  return bytesToBase64Url(packed);
}

async function decryptUsernameSession(value: string, env: Env, userId: number): Promise<string> {
  const packed = base64UrlToBytes(value);
  if (packed.length < 29) throw new Error("Invalid encrypted session value");
  const key = await crypto.subtle.importKey("raw", await usernameSessionKey(env, userId), { name: "AES-GCM" }, false, ["decrypt"]);
  const iv = packed.slice(0, 12);
  const ciphertext = packed.slice(12);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return new TextDecoder().decode(decrypted);
}

async function usernameSessionStub(env: Env, userId: number): Promise<DurableObjectStub<RoomCoordinator>> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("username-session:" + userId));
  const id = Array.from(new Uint8Array(digest).slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return env.ROOMS.getByName(id);
}

async function handleUsernameStorage(request: Request, env: Env): Promise<Response> {
  let auth;
  try {
    auth = await authenticate(request, env);
  } catch {
    return apiJson(request, env, { error: "Unauthorized" }, 401);
  }

  let stub: DurableObjectStub<RoomCoordinator>;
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
    const body = await request.json().catch(() => ({})) as { key?: unknown; value?: unknown };
    if (typeof body.key !== "string" || !/^[a-zA-Z0-9_.:-]{1,128}$/.test(body.key) ||
        typeof body.value !== "string" || body.value.length > 65536) {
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
      await stub.deleteUsernameSessionValues(key || undefined);
      return apiJson(request, env, { ok: true });
    } catch {
      return apiJson(request, env, { error: "Could not delete encrypted session" }, 500);
    }
  }

  return apiJson(request, env, { error: "Method not allowed" }, 405);
}

async function handleUsernameConfig(request: Request, env: Env): Promise<Response> {
  let auth;
  try {
    auth = await authenticate(request, env);
  } catch {
    return apiJson(request, env, { error: "Открой поиск через кнопку в личном чате бота." }, 401);
  }
  if (!env.TELEGRAM_API_ID || !env.TELEGRAM_API_HASH) {
    return apiJson(request, env, { error: "MTProto API не настроен на сервере." }, 503);
  }
  const apiId = Number(env.TELEGRAM_API_ID);
  if (!Number.isSafeInteger(apiId) || apiId <= 0) {
    return apiJson(request, env, { error: "Некорректная конфигурация MTProto." }, 503);
  }
  return apiJson(request, env, { apiId, apiHash: env.TELEGRAM_API_HASH, telegramUserId: auth.user.id });
}


const USERNAME_WORDS = [
  "amber","apple","arrow","bloom","brave","cloud","coral","crane","dream","eagle",
  "earth","ember","flame","flora","focus","fresh","glory","grace","green","happy",
  "heart","honey","light","lucky","magic","mango","maple","ocean","olive","orbit",
  "peace","pearl","pixel","power","pride","quest","quiet","river","royal","shine",
  "solar","spark","spice","stone","storm","sunny","swift","tiger","trust","vivid",
  "water","white","world","young","zebra","zenit","angel","basic","clear","dream",
];

function usernameCandidates(mode: string, seed = ""): string[] {
  const words = USERNAME_WORDS;
  if (mode === "five") return [...words].filter((word) => word.length === 5);
  if (mode === "ten") {
    const result: string[] = [];
    for (const a of words) for (const b of words) {
      const candidate = a + b;
      if (candidate.length === 10) result.push(candidate);
    }
    return result;
  }
  const normalized = seed.toLowerCase().replace(/[^a-z0-9]/g, "");
  const base = normalized.slice(0, 20);
  if (!base) return [];
  return [...new Set([
    base, base + "x", "the" + base, base + "hub", base + "world",
    "real" + base, base + "life", base + "zone",
  ])].filter((value) => value.length >= 5 && value.length <= 32);
}

async function usernameSearchStub(env: Env, userId: number): Promise<DurableObjectStub<RoomCoordinator>> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("username-search:" + userId));
  const id = Array.from(new Uint8Array(digest).slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return env.ROOMS.getByName(id);
}

async function sendUsernameMenu(env: Env, chatId: number): Promise<void> {
  await telegramApi(env, "sendMessage", {
    chat_id: chatId,
    text: "Выбери фильтр поиска username:",
    reply_markup: { inline_keyboard: [
      [{ text: "5 букв", callback_data: "uname:five" }, { text: "10 букв", callback_data: "uname:ten" }],
      [{ text: "Перевод слов", callback_data: "uname:word" }],
    ] },
  });
}

async function translateSearchWord(word: string): Promise<string> {
  const url = new URL("https://api.mymemory.translated.net/get");
  url.searchParams.set("q", word.slice(0, 100));
  url.searchParams.set("langpair", "ru|en");
  const response = await fetch(url.toString(), { headers: { "Accept": "application/json" } });
  if (!response.ok) throw new Error("TRANSLATION_UNAVAILABLE");
  const payload = await response.json() as { responseData?: { translatedText?: string } };
  const translated = (payload.responseData?.translatedText ?? "").toLowerCase().replace(/[^a-z0-9 ]/g, " ").trim();
  if (!translated || translated.includes(" " ) && translated.length > 60) throw new Error("TRANSLATION_EMPTY");
  return translated.split(/\s+/)[0].slice(0, 24);
}

async function findAvailableUsername(env: Env, userId: number, mode: string, seed = ""): Promise<string | null> {
  if (!env.USERNAME_CHECKER_URL) throw new Error("USERNAME_CHECKER_NOT_CONFIGURED");
  const stub = await usernameSearchStub(env, userId);
  const seen = new Set((await stub.getSeenUsernames(String(userId))).map((item) => item.toLowerCase()));
  const candidates = usernameCandidates(mode, seed);
  // Rotate deterministically so each "next" explores a different part of the candidate set.
  const unseen = candidates.filter((candidate) => !seen.has(candidate.toLowerCase()));
  for (const candidate of unseen.slice(0, 60)) {
    const response = await fetch(env.USERNAME_CHECKER_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: candidate }),
    });
    if (!response.ok) throw new Error("USERNAME_CHECK_FAILED");
    const result = await response.json() as { available?: boolean };
    if (result.available === true) {
      await stub.markUsernameSeen(String(userId), candidate);
      return candidate;
    }
  }
  return null;
}

async function handleUsernameCallback(env: Env, callback: NonNullable<TelegramUpdate["callback_query"]>): Promise<void> {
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
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "Напиши слово на русском — я переведу его и подберу варианты username." });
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

async function runUsernameSearch(env: Env, chatId: number, userId: number, mode: string, seed = ""): Promise<void> {
  try {
    const username = await findAvailableUsername(env, userId, mode, seed);
    if (!username) {
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "В этой подборке больше нет новых подтверждённо свободных username. Выбери другой фильтр.", reply_markup: { inline_keyboard: [[{ text: "Другой поиск", callback_data: "uname:menu" }]] } });
      return;
    }
    await telegramApi(env, "sendMessage", {
      chat_id: chatId,
      text: "Свободный username: @" + username,
      reply_markup: { inline_keyboard: [
        [{ text: "Скинуть", url: "https://t.me/" + username }],
        [{ text: "Следующий", callback_data: "uname:next" }],
      ] },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const text = message === "USERNAME_CHECKER_NOT_CONFIGURED"
      ? "Генератор готов, но достоверная проверка доступности Telegram ещё не подключена. Я не буду показывать непроверенные имена как свободные."
      : message === "TRANSLATION_UNAVAILABLE" || message === "TRANSLATION_EMPTY"
        ? "Не удалось перевести слово. Попробуй другое."
        : "Проверка username временно недоступна. Попробуй позже.";
    await telegramApi(env, "sendMessage", { chat_id: chatId, text, reply_markup: { inline_keyboard: [[{ text: "К фильтрам", callback_data: "uname:menu" }]] } });
  }
}

async function requireGroupMember(env: Env, groupId: string, userId: number): Promise<void> {
  const result = await telegramApi(env, "getChatMember", { chat_id: groupId, user_id: userId });
  const status = result.status as string;
  if (status === "left" || status === "kicked" || (status === "restricted" && result.is_member !== true)) {
    throw new Error("NOT_GROUP_MEMBER");
  }
}

async function handleProfilePhoto(request: Request, env: Env): Promise<Response> {
  let auth;
  try {
    auth = await authenticate(request, env);
  } catch {
    return apiJson(request, env, { error: "Unauthorized" }, 401);
  }

  try {
    const photos = await telegramApi(env, "getUserProfilePhotos", {
      user_id: auth.user.id,
      limit: 1,
    });
    const sizes = photos.photos?.[0] as Array<{ file_id: string; file_size?: number }> | undefined;
    if (!sizes?.length) return apiJson(request, env, { error: "Profile photo not found" }, 404);

    const photo = sizes.reduce((largest, current) =>
      (current.file_size ?? 0) > (largest.file_size ?? 0) ? current : largest
    );
    const file = await telegramApi(env, "getFile", { file_id: photo.file_id });
    if (!file.file_path) return apiJson(request, env, { error: "Profile photo unavailable" }, 404);

    const imageResponse = await fetch(
      "https://api.telegram.org/file/bot" + env.BOT_TOKEN + "/" + file.file_path
    );
    if (!imageResponse.ok) return apiJson(request, env, { error: "Profile photo download failed" }, 502);

    const headers = corsHeaders(request, env);
    headers.set("Content-Type", imageResponse.headers.get("Content-Type") ?? "image/jpeg");
    headers.set("Cache-Control", "private, max-age=300");
    return new Response(await imageResponse.arrayBuffer(), { status: 200, headers });
  } catch {
    return apiJson(request, env, { error: "Could not load Telegram profile photo" }, 502);
  }
}

function displayName(user: { first_name?: string; last_name?: string; username?: string }): string {
  const full = [user.first_name, user.last_name].filter(Boolean).join(" ").trim();
  return (full || (user.username ? "@" + user.username : "Участник")).slice(0, 80);
}

async function handleTelegramWebhook(request: Request, env: Env): Promise<Response> {
  const supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token") ?? "";
  if (!env.TELEGRAM_WEBHOOK_SECRET || !safeEqual(supplied, env.TELEGRAM_WEBHOOK_SECRET)) {
    return json({ error: "Unauthorized" }, 401);
  }

  const update = await request.json() as TelegramUpdate;
  if (update.callback_query) {
    try { await handleUsernameCallback(env, update.callback_query); }
    catch (error) { console.error("Username callback failed", error); }
    return json({ ok: true });
  }
  const message = update.message;
  if (!message?.text || !message.from) return json({ ok: true });

  const command = message.text.trim().split(/\s+/)[0].split("@")[0].toLowerCase();

  if (message.chat.type === "private") {
    if (message.text.trim().startsWith("/start") || ["/search", "/поиск"].includes(command)) {
      const greeting = [
        "Привет! Здесь можно искать свободные Telegram username.",
        "",
        "Выбери фильтр: 5 букв, 10 букв или перевод русского слова.",
        "Также здесь можно создать голосовую комнату: добавь бота в группу и используй /создать комнату.",
      ].join("\\n");
      await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: greeting, reply_markup: { inline_keyboard: [
        [{ text: "Поиск username", callback_data: "uname:menu" }],
        [{ text: "Добавить бота в группу", url: "https://t.me/Znonkitelegabot?startgroup=true" }],
      ] } });
      return json({ ok: true });
    }
    const searchStub = await usernameSearchStub(env, message.from.id);
    const mode = await searchStub.getUsernameSearchMode(String(message.from.id));
    if (mode === "word") {
      try {
        const translated = await translateSearchWord(message.text.trim());
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "Перевод: " + translated + ". Проверяю варианты…" });
        await runUsernameSearch(env, message.chat.id, message.from.id, "word", translated);
      } catch {
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "Не удалось перевести слово. Напиши другое или выбери фильтр заново." });
      }
      return json({ ok: true });
    }
    return json({ ok: true });
  }

  /* legacy private-menu handler intentionally removed */
  if (false) {
    if (!["/start", "/search", "/поиск"].includes(command)) return json({ ok: true });

    const greeting = [
      "👋 Привет! Я помогу создать голосовую или видеокомнату прямо в Telegram.",
      "",
      "Чтобы начать:",
      "— Добавь меня в свою группу.",
      "— Выдай мне права администратора — они нужны для проверки участников и публикации комнаты.",
      "— Напиши в группе /create@Znonkitelegabot.",
      "",
      "Я отправлю в группу кнопку для входа. В комнате смогут общаться до 4 участников одновременно.",
      "",
      "Для поиска свободных username используй кнопки ниже.",
    ].join("\n");

    try {
      const bot = await telegramApi(env, "getMe", {}) as { username?: string };
      const keyboard = {
        inline_keyboard: [
          [
            { text: "Поиск username", web_app: { url: "https://telegram-voice-rooms.pages.dev/username-search.html" } },
            { text: "Фильтры", web_app: { url: "https://telegram-voice-rooms.pages.dev/username-search.html?tab=filters" } },
          ],
          ...(bot.username ? [[{ text: "Добавить бота в группу", url: "https://t.me/" + bot.username + "?startgroup=true" }]] : []),
        ],
      };
      await telegramApi(env, "sendMessage", {
        chat_id: message.chat.id,
        text: greeting,
        reply_markup: keyboard,
      });
    } catch (error) {
      console.error("Could not send private start greeting", error);
      return json({ ok: false, error: "Could not send start message" }, 500);
    }
    return json({ ok: true });
  }

  if (!["group", "supergroup"].includes(message.chat.type)) return json({ ok: true });
  if (!["/создать", "/create_room", "/create"].includes(command)) return json({ ok: true });
  if (command === "/создать" && !/^\/создать(?:@\w+)?\s+комнату\b/i.test(message.text.trim())) {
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
      livekitRoomName,
    });
    await createRoomOnLiveKit(env.LIVEKIT_URL, env.LIVEKIT_API_KEY, env.LIVEKIT_API_SECRET, livekitRoomName);

    const launchUrl = new URL(env.MINI_APP_URL);
    launchUrl.searchParams.set("startapp", "vr_" + roomId);
    const sent = await telegramApi(env, "sendMessage", {
      chat_id: message.chat.id,
      text: "Голосовая комната активна — можно присоединиться\nСоздатель: " + name + "\nУчастников: 0/4",
      reply_to_message_id: message.message_id,
      reply_markup: {
        inline_keyboard: [[{ text: "Перейти в комнату", url: launchUrl.toString() }]],
      },
    });
    await stub.setTelegramMessageId(sent.message_id);
  } catch (error) {
    await stub.leave(String(message.from.id)).catch(() => undefined);
    return json({ ok: false, error: error instanceof Error ? error.message : "Room creation failed" }, 500);
  }

  return json({ ok: true });
}

async function updateGroupCard(env: Env, snapshot: Awaited<ReturnType<RoomCoordinator["getSnapshot"]>>): Promise<void> {
  if (!snapshot.room.telegramMessageId) return;
  const closed = snapshot.room.status === "closed";
  const text = closed
    ? "Голосовая комната завершена"
    : "Голосовая комната активна — можно присоединиться\nСоздатель: " + snapshot.room.creatorName + "\nУчастников: " + snapshot.participants.length + "/4";
  const replyMarkup = closed ? { inline_keyboard: [] } : (() => {
    const launchUrl = new URL(env.MINI_APP_URL);
    launchUrl.searchParams.set("startapp", "vr_" + snapshot.room.roomId);
    return { inline_keyboard: [[{ text: "Перейти в комнату", url: launchUrl.toString() }]] };
  })();
  await telegramApi(env, "editMessageText", {
    chat_id: snapshot.room.groupId,
    message_id: snapshot.room.telegramMessageId,
    text,
    reply_markup: replyMarkup,
  }).catch(() => undefined);
}

function roomStub(env: Env, roomId: string): DurableObjectStub<RoomCoordinator> {
  if (!/^[a-f0-9]{32}$/.test(roomId)) throw new Error("INVALID_ROOM_ID");
  return env.ROOMS.getByName(roomId);
}

async function handleRoomRequest(request: Request, env: Env, roomId: string, action: string): Promise<Response> {
  let stub: DurableObjectStub<RoomCoordinator>;
  let snapshot;
  try {
    stub = roomStub(env, roomId);
    snapshot = await stub.getSnapshot();
  } catch {
    return apiJson(request, env, { error: "Room not found" }, 404);
  }

  let userId: string;
  let name = "Участник";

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
        error: status === 403
          ? "You are not a member of the group that created this room"
          : "Could not verify group membership",
      }, status);
    }

    userId = String(auth.user.id);
    name = displayName(auth.user);
  } else {
    try {
      const session = await verifyRoomSessionToken(
        request.headers.get("X-Room-Session") ?? "",
        env.ROOM_SESSION_SECRET,
        roomId,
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
        photoUrl: auth.user.photo_url,
      });
        joined = true;
        const token = await createParticipantToken(
          env.LIVEKIT_API_KEY,
          env.LIVEKIT_API_SECRET,
          snapshot.room.livekitRoomName,
          userId,
          name,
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
          canKick: userId === snapshot.room.creatorId,
        });
      } catch (error) {
        if (joined) {
          await removeParticipantFromLiveKit(
            env.LIVEKIT_URL,
            env.LIVEKIT_API_KEY,
            env.LIVEKIT_API_SECRET,
            snapshot.room.livekitRoomName,
            userId,
          ).catch(() => undefined);
          const result = await stub.leave(userId).catch(() => null);
          if (result) await updateGroupCard(env, result.snapshot);
        }
        throw error;
      }
    }

    if (action === "kick") {
      const body = await request.json().catch(() => ({})) as { targetUserId?: unknown };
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
          targetUserId,
        );
      } catch (error) {
        console.error("LiveKit participant removal failed during kick", targetUserId, error);
      }
      await updateGroupCard(env, result.snapshot);
      return apiJson(request, env, {
        ok: true,
        closed: result.closed,
        participants: result.snapshot.participants,
      });
    }

    if (action === "heartbeat") {
      const body = await request.json().catch(() => ({})) as { micEnabled?: unknown };
      snapshot = await stub.heartbeat(userId, body.micEnabled === true);
      return apiJson(request, env, { ok: true, participants: snapshot.participants });
    }

    if (action === "leave") {
      // Remove the database participant even if LiveKit already disconnected
      // them or its API is temporarily unavailable. Otherwise the room can
      // remain permanently occupied and its Telegram card never closes.
      const liveKitRemoval = await removeParticipantFromLiveKit(
        env.LIVEKIT_URL,
        env.LIVEKIT_API_KEY,
        env.LIVEKIT_API_SECRET,
        snapshot.room.livekitRoomName,
        userId,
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
    if (message === "ROOM_FULL") return apiJson(request, env, { error: "ROOM_FULL", message: "В комнате уже 4 участника" }, 409);
    if (message === "PARTICIPANT_CLEANUP") return apiJson(request, env, { error: "PARTICIPANT_CLEANUP", message: "Участник ещё отключается, попробуйте войти через несколько секунд" }, 409);
    if (message === "ROOM_CLOSED") return apiJson(request, env, { error: "ROOM_CLOSED", message: "Комната уже закрыта" }, 410);
    if (message === "NOT_IN_ROOM") return apiJson(request, env, { error: "NOT_IN_ROOM" }, 409);
    if (message === "ROOM_BANNED") return apiJson(request, env, { error: "ROOM_BANNED" }, 403);
    if (message === "FORBIDDEN") return apiJson(request, env, { error: "FORBIDDEN" }, 403);
    return apiJson(request, env, { error: message }, 500);
  }
}

export { RoomCoordinator };

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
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
          { command: "create", description: "Создать голосовую комнату" },
          { command: "search", description: "Поиск свободных username" },
        ],
      });
      const webhookUrl = new URL("/telegram/webhook", request.url).toString();
      const webhook = await telegramApi(env, "setWebhook", {
        url: webhookUrl,
        secret_token: env.TELEGRAM_WEBHOOK_SECRET,
        allowed_updates: ["message"],
      });
      return json({ ok: true, commands, webhook });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "telegram-voice-rooms" });
    }

    return json({ error: "Not found" }, 404);
  },
};
