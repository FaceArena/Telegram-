import { describe, expect, it } from "vitest";
import { decryptTelegramSession, encryptTelegramSession, isValidTelegramUsername } from "../src/username/telegram";

describe("Telegram service session encryption", () => {
  it("round-trips the session using the Telegram API hash as key material", async () => {
    const session = "1AAExampleSessionSecretValue";
    const apiHash = "0123456789abcdef0123456789abcdef";
    const encrypted = await encryptTelegramSession(session, apiHash);

    expect(encrypted).not.toContain(session);
    await expect(decryptTelegramSession(encrypted, apiHash)).resolves.toBe(session);
  });

  it("rejects decryption with a different API hash", async () => {
    const encrypted = await encryptTelegramSession("session-secret", "a".repeat(32));

    await expect(decryptTelegramSession(encrypted, "b".repeat(32))).rejects.toThrow();
  });
});

describe("Telegram username validation", () => {
  it("accepts usernames Telegram can check", () => {
    expect(isValidTelegramUsername("hello")).toBe(true);
    expect(isValidTelegramUsername("user_name_2026")).toBe(true);
  });

  it("rejects usernames outside Telegram's length and character rules", () => {
    expect(isValidTelegramUsername("abcd")).toBe(false);
    expect(isValidTelegramUsername("1hello")).toBe(false);
    expect(isValidTelegramUsername("hello-world")).toBe(false);
    expect(isValidTelegramUsername("a".repeat(33))).toBe(false);
  });
});
