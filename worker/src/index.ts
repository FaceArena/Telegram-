import { RoomCoordinator } from "./rooms/RoomCoordinator";
import { verifyTelegramInitData } from "./security/telegram";
import { createParticipantToken, createRoomOnLiveKit, removeParticipantFromLiveKit } from "./livekit/jwt";
import { createRoomSessionToken, verifyRoomSessionToken } from "./security/session";
import QRCode from "qrcode";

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
  TELEGRAM_API_ID: string;
  TELEGRAM_API_HASH: string;
  USERNAME_ADMIN_KEY: string;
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


const USERNAME_WORDS = [
  "amber","apple","arrow","bloom","brave","cloud","coral","crane","dream","eagle",
  "earth","ember","flame","flora","focus","fresh","glory","grace","green","happy",
  "heart","honey","light","lucky","magic","mango","maple","ocean","olive","orbit",
  "peace","pearl","pixel","power","pride","quest","quiet","river","royal","shine",
  "solar","spark","spice","stone","storm","sunny","swift","tiger","trust","vivid",
  "water","white","world","young","zebra","zenit","angel","basic","clear",
];

function usernameCandidates(mode: string, seed = ""): string[] {
  const words = USERNAME_WORDS;
  if (mode === "five") return [...new Set(words)].filter((word) => word.length === 5);
  if (mode === "ten") {
    const result: string[] = [];
    for (const a of words) for (const b of words) {
      const candidate = a + b;
      if (candidate.length === 10) result.push(candidate);
    }
    return [...new Set(result)];
  }
  const base = seed.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 24);
  if (!base) return [];
  return [...new Set([base, "the" + base, base + "hub", base + "world", "real" + base, base + "life", base + "zone"])]
    .filter((value) => value.length >= 5 && value.length <= 32);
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
  if (!translated) throw new Error("TRANSLATION_EMPTY");
  return translated.split(/\s+/)[0].slice(0, 24);
}

async function usernameServiceStub(env: Env): Promise<DurableObjectStub<RoomCoordinator>> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("username-service:telegram"));
  const id = Array.from(new Uint8Array(digest).slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return env.ROOMS.getByName(id);
}

async function findAvailableUsername(env: Env, userId: number, mode: string, seed = ""): Promise<string | null> {
  const userStub = await usernameSearchStub(env, userId);
  const seen = new Set((await userStub.getSeenUsernames(String(userId))).map((item) => item.toLowerCase()));
  const candidates = usernameCandidates(mode, seed).filter((candidate) => !seen.has(candidate.toLowerCase()));
  const service = await usernameServiceStub(env);
  const available = await service.checkTelegramUsernames(candidates.slice(0, 60));
  if (available) await userStub.markUsernameSeen(String(userId), available);
  return available;
}

async function runUsernameSearch(env: Env, chatId: number, userId: number, mode: string, seed = ""): Promise<void> {
  try {
    const username = await findAvailableUsername(env, userId, mode, seed);
    if (!username) {
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "В этой подборке больше нет новых подтверждённо свободных username.", reply_markup: { inline_keyboard: [[{ text: "Другой поиск", callback_data: "uname:menu" }]] } });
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
      ? "Генератор работает, но достоверная проверка доступности Telegram ещё не подключена. Непроверенные имена не показываю."
      : "Проверка username временно недоступна. Попробуй позже.";
    await telegramApi(env, "sendMessage", { chat_id: chatId, text, reply_markup: { inline_keyboard: [[{ text: "К фильтрам", callback_data: "uname:menu" }]] } });
  }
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
  if (data === "uname:next") {
    const state = await stub.getUsernameSearchMode(String(userId));
    if (!state) { await sendUsernameMenu(env, chatId); return; }
    const [mode, seed] = state.split(":", 2);
    await runUsernameSearch(env, chatId, userId, mode, seed ?? "");
    return;
  }
  if (data.startsWith("uname:")) {
    const mode = data.slice("uname:".length);
    if (!["five", "ten", "word"].includes(mode)) return;
    await stub.setUsernameSearchMode(String(userId), mode);
    if (mode === "word") {
      await telegramApi(env, "sendMessage", { chat_id: chatId, text: "Напиши слово на русском — я переведу его и подберу варианты." });
      return;
    }
    await runUsernameSearch(env, chatId, userId, mode);
  }
}


const USERNAME_AUTH_PAGE = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Telegram username checker — authorization</title>
<style>
:root{color-scheme:dark;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#080b12;color:#edf2ff}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px}
main{width:min(100%,430px);background:#111827;border:1px solid #253149;border-radius:22px;padding:24px;box-shadow:0 24px 80px #0008}
h1{font-size:21px;margin:0 0 8px}p{color:#9eacc5;line-height:1.5;font-size:14px}
button,input{width:100%;border:0;border-radius:12px;padding:14px;font-size:15px}
button{background:#2563eb;color:white;font-weight:650;margin-top:12px}
input{background:#080d18;color:#fff;border:1px solid #2b3b58;margin-top:10px}
#qr{display:none;width:260px;height:260px;background:white;padding:10px;border-radius:14px;margin:18px auto}
#status{padding:12px;background:#0a1220;border-radius:12px;margin-top:16px;overflow-wrap:anywhere}
small{color:#8797b3}a{color:#8ab4ff;overflow-wrap:anywhere}
</style></head><body><main>
<h1>Подключение служебного Telegram</h1>
<p>Это одноразовая авторизация отдельного аккаунта. Пользователям бота вход не понадобится. Сессия будет сохранена зашифрованной в Cloudflare Durable Object.</p>
<button id="start">Создать QR-код</button>
<img id="qr" alt="Telegram login QR">
<p id="open" hidden><a id="tg" href="#">Открыть ссылку входа в Telegram</a></p>
<div id="status">Проверяю состояние…</div>
<div id="twofa" hidden><input id="password" type="password" autocomplete="current-password" placeholder="Пароль двухэтапной проверки"><button id="send">Подтвердить</button></div>
<small>Не отправляй QR-код или ссылку входа другим людям.</small>
</main><script>
const key=location.hash.slice(1);const headers={"X-Username-Admin-Key":key,"Content-Type":"application/json"};
const statusEl=document.getElementById("status"),qr=document.getElementById("qr"),open=document.getElementById("open"),tg=document.getElementById("tg"),twofa=document.getElementById("twofa");
async function api(path,method="GET",body){const r=await fetch(path,{method,headers,body:body?JSON.stringify(body):undefined,cache:"no-store"});const d=await r.json();if(!r.ok)throw new Error(d.error||"Request failed");return d}
function render(s){statusEl.textContent=({not_started:"Авторизация ещё не запущена",connecting:"Подключаюсь к Telegram…",waiting_qr:"Открой Telegram → Настройки → Устройства и подтверди вход по QR",password_required:"Telegram запросил пароль двухэтапной проверки",authorized:"Служебный аккаунт подключён. Проверка username готова.",session_exists:"Сессия уже сохранена. Проверяю её при первом поиске.",error:"Ошибка авторизации: "+(s.error||"неизвестная ошибка")})[s.status]||s.status;
if(s.qrUrl&&s.status==="waiting_qr"){qr.style.display="block";fetch("/api/admin/username-auth/qr.svg?t="+Date.now(),{headers:{"X-Username-Admin-Key":key},cache:"no-store"}).then(r=>{if(!r.ok)throw new Error("QR unavailable");return r.blob()}).then(blob=>{const previous=qr.src;qr.src=URL.createObjectURL(blob);if(previous.startsWith("blob:"))URL.revokeObjectURL(previous)}).catch(()=>{});tg.href=s.qrUrl;open.hidden=false}else{qr.style.display="none";open.hidden=true}
twofa.hidden=s.status!=="password_required";}
async function poll(){try{render(await api("/api/admin/username-auth/status"));}catch(e){statusEl.textContent=e.message}}
document.getElementById("start").onclick=async()=>{try{render(await api("/api/admin/username-auth/start","POST",{}));await poll()}catch(e){statusEl.textContent=e.message}};
document.getElementById("send").onclick=async()=>{try{await api("/api/admin/username-auth/password","POST",{password:document.getElementById("password").value});document.getElementById("password").value="";await poll()}catch(e){statusEl.textContent=e.message}};
if(!key)statusEl.textContent="Нет ключа доступа в ссылке.";else poll();setInterval(poll,2500);
</script></body></html>`;

function usernameAdminAuthorized(request: Request, env: Env): boolean {
  return Boolean(env.USERNAME_ADMIN_KEY) && safeEqual(
    request.headers.get("X-Username-Admin-Key") ?? "",
    env.USERNAME_ADMIN_KEY,
  );
}

async function handleUsernameAdminRequest(request: Request, env: Env, path: string): Promise<Response> {
  if (path === "/admin/username-auth" && request.method === "GET") {
    return new Response(USERNAME_AUTH_PAGE, {
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
    });
  }
  if (!usernameAdminAuthorized(request, env)) return json({ error: "Unauthorized" }, 401);
  const service = await usernameServiceStub(env);
  if (path === "/api/admin/username-auth/start" && request.method === "POST") {
    return json(await service.startUsernameQrAuthorization());
  }
  if (path === "/api/admin/username-auth/status" && request.method === "GET") {
    return json(service.getUsernameQrAuthorizationStatus());
  }
  if (path === "/api/admin/username-auth/password" && request.method === "POST") {
    const body = await request.json().catch(() => ({})) as { password?: unknown };
    if (typeof body.password !== "string" || body.password.length < 1 || body.password.length > 256) {
      return json({ error: "Invalid password" }, 400);
    }
    try {
      await service.submitUsernameTwoFactorPassword(body.password);
      return json({ ok: true });
    } catch {
      return json({ error: "Two-factor password is not requested" }, 409);
    }
  }
  if (path === "/api/admin/username-auth/qr.svg" && request.method === "GET") {
    const status = await service.getUsernameQrAuthorizationStatus();
    if (status.status !== "waiting_qr" || !status.qrUrl || (status.expires ?? 0) * 1000 < Date.now()) {
      return new Response("QR expired", { status: 404 });
    }
    const svg = await QRCode.toString(status.qrUrl, { type: "svg", width: 280, margin: 2, color: { dark: "#111827", light: "#ffffff" } });
    return new Response(svg, { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "no-store" } });
  }
  return json({ error: "Not found" }, 404);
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
      ].join("\n");
      await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: greeting, reply_markup: { inline_keyboard: [
        [{ text: "Поиск username", callback_data: "uname:menu" }],
        [{ text: "Добавить бота в группу", url: "https://t.me/Znonkitelegabot?startgroup=true" }],
      ] } });
      return json({ ok: true });
    }
    const searchStub = await usernameSearchStub(env, message.from.id);
    const mode = await searchStub.getUsernameSearchMode(String(message.from.id));
    if (mode === "word" || mode?.startsWith("word:")) {
      try {
        const translated = await translateSearchWord(message.text.trim());
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "Перевод: " + translated + ". Проверяю варианты…" });
        await searchStub.setUsernameSearchMode(String(message.from.id), "word:" + translated);
        await runUsernameSearch(env, message.chat.id, message.from.id, "word", translated);
      } catch {
        await telegramApi(env, "sendMessage", { chat_id: message.chat.id, text: "Не удалось перевести слово. Напиши другое или выбери фильтр заново." });
      }
      return json({ ok: true });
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
    if (url.pathname === "/admin/username-auth" || url.pathname.startsWith("/api/admin/username-auth/")) {
      return handleUsernameAdminRequest(request, env, url.pathname);
    }
    if (request.method === "POST" && url.pathname === "/telegram/webhook") {
      return handleTelegramWebhook(request, env);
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
        allowed_updates: ["message", "callback_query"],
      });
      return json({ ok: true, commands, webhook });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "telegram-voice-rooms" });
    }

    return json({ error: "Not found" }, 404);
  },
};
