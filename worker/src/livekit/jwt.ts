function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function encodeJson(value: unknown): string {
  return base64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function sign(payload: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return base64Url(new Uint8Array(signature));
}

export async function createLiveKitJwt(
  apiKey: string,
  apiSecret: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = encodeJson({ alg: "HS256", typ: "JWT" });
  const payload = encodeJson(claims);
  const unsigned = header + "." + payload;
  return unsigned + "." + await sign(unsigned, apiSecret);
}

export async function createParticipantToken(
  apiKey: string,
  apiSecret: string,
  roomName: string,
  identity: string,
  displayName: string,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: identity,
    name: displayName.slice(0, 80),
    nbf: now - 5,
    exp: now + 10 * 60,
    video: {
      roomJoin: true,
      room: roomName,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true,
    },
  });
}

export async function createRoomOnLiveKit(
  livekitUrl: string,
  apiKey: string,
  apiSecret: string,
  roomName: string,
): Promise<void> {
  const host = livekitUrl.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:").replace(/\/+$/, "");
  const now = Math.floor(Date.now() / 1000);
  const token = await createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: "telegram-voice-rooms",
    nbf: now - 5,
    exp: now + 60,
    video: { roomCreate: true },
  });

  const response = await fetch(host + "/twirp/livekit.RoomService/CreateRoom", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name: roomName,
      emptyTimeout: 900,
      maxParticipants: 4,
    }),
  });

  if (!response.ok && response.status !== 409) {
    const detail = await response.text();
    throw new Error("LiveKit room creation failed: " + response.status + " " + detail.slice(0, 300));
  }
}


export async function removeParticipantFromLiveKit(
  livekitUrl: string,
  apiKey: string,
  apiSecret: string,
  roomName: string,
  identity: string,
): Promise<void> {
  const host = livekitUrl.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:").replace(/\/+$/, "");
  const now = Math.floor(Date.now() / 1000);
  const token = await createLiveKitJwt(apiKey, apiSecret, {
    iss: apiKey,
    sub: "telegram-voice-rooms-admin",
    nbf: now - 5,
    exp: now + 60,
    video: {
      roomAdmin: true,
      room: roomName,
    },
  });

  const response = await fetch(host + "/twirp/livekit.RoomService/RemoveParticipant", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      room: roomName,
      identity,
      revokeTokenTs: String(now),
    }),
  });

  if (!response.ok) {
    const detail = await response.text();
    if (/participant does not exist/i.test(detail)) return;
    throw new Error("LiveKit participant revocation failed: " + response.status + " " + detail.slice(0, 300));
  }
}
