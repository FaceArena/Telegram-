import { readFileSync } from "node:fs";
import { Script } from "node:vm";

const html = readFileSync(new URL("../../voice-chat.html", import.meta.url), "utf8");
const inlineScripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map((match) => match[1])
  .filter((source) => source.trim().length > 0);

if (inlineScripts.length === 0) {
  throw new Error("No inline application script found in voice-chat.html");
}

new Script(inlineScripts.at(-1), { filename: "voice-chat.html:inline-script" });
process.stdout.write("voice-chat.html inline JavaScript syntax: OK\n");
