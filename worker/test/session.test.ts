import { describe, expect, it } from "vitest";
import { createRoomSessionToken, verifyRoomSessionToken } from "../src/security/session";

describe("room session tokens", () => {
  const secret = "test-session-secret-with-at-least-32-characters";
  const roomId = "0123456789abcdef0123456789abcdef";

  it("creates a room-scoped token for its participant", async () => {
    const token = await createRoomSessionToken(secret, roomId, "123456", 1_800_000_000);
    const session = await verifyRoomSessionToken(token, secret, roomId, 1_800_000_001);
    expect(session.userId).toBe("123456");
    expect(session.roomId).toBe(roomId);
  });

  it("rejects a token used for a different room", async () => {
    const token = await createRoomSessionToken(secret, roomId, "123456", 1_800_000_000);
    await expect(verifyRoomSessionToken(token, secret, "ffffffffffffffffffffffffffffffff", 1_800_000_001))
      .rejects.toThrow("invalid");
  });

  it("rejects expired tokens", async () => {
    const token = await createRoomSessionToken(secret, roomId, "123456", 1_800_000_000);
    await expect(verifyRoomSessionToken(token, secret, roomId, 1_800_043_201))
      .rejects.toThrow("expired");
  });

  it("rejects modified tokens", async () => {
    const token = await createRoomSessionToken(secret, roomId, "123456", 1_800_000_000);
    const [payload, signature] = token.split(".");
    const changed = payload + "." + (signature[0] === "a" ? "b" : "a") + signature.slice(1);
    await expect(verifyRoomSessionToken(changed, secret, roomId, 1_800_000_001))
      .rejects.toThrow("signature");
  });
});
