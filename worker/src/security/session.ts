function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function decodeBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function signature(value: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signed = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return encodeBase64Url(new Uint8Array(signed));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

export interface RoomSession {
  roomId: string;
  userId: string;
  expiresAt: number;
}

export async function createRoomSessionToken(
  secret: string,
  roomId: string,
  userId: string,
  now = Math.floor(Date.now() / 1000),
): Promise<string> {
  if (!secret || secret.length < 32) throw new Error("ROOM_SESSION_SECRET must contain at least 32 characters");
  const payload = encodeBase64Url(new TextEncoder().encode(JSON.stringify({
    roomId,
    userId,
    expiresAt: now + 12 * 60 * 60,
  })));
  return payload + "." + await signature(payload, secret);
}

export async function verifyRoomSessionToken(
  token: string,
  secret: string,
  expectedRoomId: string,
  now = Math.floor(Date.now() / 1000),
): Promise<RoomSession> {
  if (!secret || secret.length < 32) throw new Error("Room session signing is not configured");
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new Error("Invalid room session");
  const expected = await signature(parts[0], secret);
  if (!constantTimeEqual(expected, parts[1])) throw new Error("Invalid room session signature");

  let session: RoomSession;
  try {
    session = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0]))) as RoomSession;
  } catch {
    throw new Error("Invalid room session payload");
  }
  if (
    session.roomId !== expectedRoomId ||
    typeof session.userId !== "string" ||
    !/^\d+$/.test(session.userId) ||
    !Number.isSafeInteger(session.expiresAt) ||
    session.expiresAt <= now
  ) {
    throw new Error("Room session expired or invalid");
  }
  return session;
}
