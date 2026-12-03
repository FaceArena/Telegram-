import { Api, TelegramClient } from "telegram";
import { StringSession } from "telegram/sessions";

export function isValidTelegramUsername(username: string): boolean {
  return /^[a-z][a-z0-9_]{4,31}$/i.test(username);
}

export interface TelegramQrCode {
  url: string;
  expires: number;
}

export function createTelegramClient(session: string, apiId: string, apiHash: string): TelegramClient {
  const numericApiId = Number(apiId);
  if (!Number.isInteger(numericApiId) || numericApiId <= 0 || !apiHash) {
    throw new Error("TELEGRAM_API_CREDENTIALS_INVALID");
  }
  return new TelegramClient(new StringSession(session), numericApiId, apiHash, {
    connectionRetries: 2,
    requestRetries: 1,
    useWSS: false,
    floodSleepThreshold: 0,
  });
}

export async function encryptTelegramSession(session: string, apiHash: string): Promise<string> {
  const material = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode("telegram-username-session:" + apiHash),
  );
  const key = await crypto.subtle.importKey("raw", material, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(session),
  );
  const bytes = new Uint8Array(iv.length + ciphertext.byteLength);
  bytes.set(iv);
  bytes.set(new Uint8Array(ciphertext), iv.length);
  return btoa(String.fromCharCode(...bytes));
}

export async function decryptTelegramSession(encrypted: string, apiHash: string): Promise<string> {
  const bytes = Uint8Array.from(atob(encrypted), (char) => char.charCodeAt(0));
  if (bytes.length < 29) throw new Error("TELEGRAM_SESSION_INVALID");
  const material = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode("telegram-username-session:" + apiHash),
  );
  const key = await crypto.subtle.importKey("raw", material, "AES-GCM", false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12) },
    key,
    bytes.slice(12),
  );
  return new TextDecoder().decode(plaintext);
}

export async function checkTelegramUsernames(
  session: string,
  apiId: string,
  apiHash: string,
  candidates: string[],
): Promise<string | null> {
  const client = createTelegramClient(session, apiId, apiHash);
  await client.connect();
  try {
    if (!(await client.checkAuthorization())) throw new Error("TELEGRAM_SESSION_NOT_AUTHORIZED");
    for (const username of candidates.filter(isValidTelegramUsername)) {
      const available = await client.invoke(new Api.account.CheckUsername({ username }));
      if (available === true) return username;
    }
    return null;
  } finally {
    await client.disconnect().catch(() => undefined);
  }
}

export async function authorizeTelegramByQr(
  apiId: string,
  apiHash: string,
  onQr: (qr: TelegramQrCode) => Promise<void>,
  onPassword: (hint?: string) => Promise<string>,
): Promise<string> {
  const session = new StringSession("");
  const numericApiId = Number(apiId);
  if (!Number.isInteger(numericApiId) || numericApiId <= 0 || !apiHash) {
    throw new Error("TELEGRAM_API_CREDENTIALS_INVALID");
  }
  const client = new TelegramClient(session, numericApiId, apiHash, {
    connectionRetries: 2,
    requestRetries: 1,
    useWSS: false,
    floodSleepThreshold: 0,
  });
  await client.connect();
  try {
    await client.signInUserWithQrCode(
      { apiId: Number(apiId), apiHash },
      {
        qrCode: async ({ token, expires }) => {
          await onQr({
            url: "tg://login?token=" + token.toString("base64url"),
            expires,
          });
        },
        password: onPassword,
        onError: async () => true,
      },
    );
    return session.save();
  } finally {
    await client.disconnect().catch(() => undefined);
  }
}
