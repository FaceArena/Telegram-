import { describe, expect, it } from "vitest";
import { verifyTelegramInitData } from "../src/security/telegram";

async function hmac(key: CryptoKey | Uint8Array, value: string): Promise<ArrayBuffer> {
  const keyBytes = key instanceof Uint8Array ? new Uint8Array(key.byteLength) : null;
  if (key instanceof Uint8Array && keyBytes) keyBytes.set(key);
  const cryptoKey = key instanceof Uint8Array
    ? await crypto.subtle.importKey("raw", keyBytes!.buffer, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
    : key;
  return crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function signedInitData(botToken: string, authDate: number): Promise<string> {
  const params = new URLSearchParams({
    auth_date: String(authDate),
    query_id: "AAE-test",
    start_param: "vr_0123456789abcdef0123456789abcdef",
    user: JSON.stringify({ id: 123456, first_name: "Test", username: "tester" }),
  });
  const data = Array.from(params.entries()).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => key + "=" + value).join("\n");
  const secret = await hmac(new TextEncoder().encode("WebAppData"), botToken);
  params.set("hash", toHex(await hmac(new Uint8Array(secret), data)));
  return params.toString();
}

describe("Telegram Mini App initData validation", () => {
  it("accepts a correctly signed, recent payload", async () => {
    const now = 1_800_000_000;
    const raw = await signedInitData("123:bot-token", now - 10);
    const result = await verifyTelegramInitData(raw, "123:bot-token", now);
    expect(result.user.id).toBe(123456);
    expect(result.startParam).toBe("vr_0123456789abcdef0123456789abcdef");
  });

  it("rejects a modified payload", async () => {
    const now = 1_800_000_000;
    const raw = await signedInitData("123:bot-token", now - 10);
    await expect(verifyTelegramInitData(raw.replace("tester", "attacker"), "123:bot-token", now))
      .rejects.toThrow("signature mismatch");
  });

  it("rejects expired payloads", async () => {
    const now = 1_800_000_000;
    const raw = await signedInitData("123:bot-token", now - 3601);
    await expect(verifyTelegramInitData(raw, "123:bot-token", now)).rejects.toThrow("expired");
  });
});
