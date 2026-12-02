export interface TelegramUser {
  id: number;
  first_name?: string;
  last_name?: string;
  username?: string;
  photo_url?: string;
}

export interface VerifiedTelegramInitData {
  user: TelegramUser;
  authDate: number;
  startParam?: string;
}

function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmac(key: CryptoKey | Uint8Array, value: string): Promise<ArrayBuffer> {
  const keyBytes = key instanceof Uint8Array ? new Uint8Array(key.byteLength) : null;
  if (key instanceof Uint8Array && keyBytes) keyBytes.set(key);
  const cryptoKey = key instanceof Uint8Array
    ? await crypto.subtle.importKey("raw", keyBytes!.buffer, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
    : key;
  return crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

export async function verifyTelegramInitData(
  raw: string,
  botToken: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<VerifiedTelegramInitData> {
  if (!raw || raw.length > 8192) throw new Error("Invalid Telegram initData");
  const params = new URLSearchParams(raw);
  const receivedHash = params.get("hash");
  const authDateValue = params.get("auth_date");
  const userValue = params.get("user");
  if (!receivedHash || !authDateValue || !userValue) throw new Error("Incomplete Telegram initData");

  params.delete("hash");
  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => key + "=" + value)
    .join("\n");

  const secret = await hmac(new TextEncoder().encode("WebAppData"), botToken);
  const calculatedHash = hex(await hmac(new Uint8Array(secret), dataCheckString));
  if (!constantTimeEqual(calculatedHash, receivedHash.toLowerCase())) {
    throw new Error("Telegram initData signature mismatch");
  }

  const authDate = Number(authDateValue);
  if (!Number.isSafeInteger(authDate) || authDate > nowSeconds + 30 || nowSeconds - authDate > 3600) {
    throw new Error("Telegram initData expired");
  }

  let user: TelegramUser;
  try {
    user = JSON.parse(userValue) as TelegramUser;
  } catch {
    throw new Error("Invalid Telegram user payload");
  }
  if (!Number.isSafeInteger(user.id) || user.id <= 0) throw new Error("Invalid Telegram user");

  return {
    user,
    authDate,
    startParam: params.get("start_param") ?? undefined,
  };
}
