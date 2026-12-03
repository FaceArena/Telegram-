import { readFileSync } from "node:fs";
import { Script } from "node:vm";
import { spawnSync } from "node:child_process";

const html = readFileSync(new URL("../../voice-chat.html", import.meta.url), "utf8");
const inlineScripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map((match) => match[1])
  .filter((source) => source.trim().length > 0);

if (inlineScripts.length === 0) {
  throw new Error("No inline application script found in voice-chat.html");
}

new Script(inlineScripts.at(-1), { filename: "voice-chat.html:inline-script" });

const requiredMarkup = [
  'id="audioSettingsSheet"',
  'id="microphoneSelect"',
  'id="speakerSelect"',
  'id="micLoadingSpinner"',
];
for (const marker of requiredMarkup) {
  if (!html.includes(marker)) throw new Error(`Missing audio UI element: ${marker}`);
}

const requiredBehavior = [
  "navigator.mediaDevices.enumerateDevices()",
  "switchActiveDevice('audioinput'",
  "switchActiveDevice('audiooutput'",
  "is-connecting",
];
for (const marker of requiredBehavior) {
  if (!inlineScripts.at(-1).includes(marker)) {
    throw new Error(`Missing audio device / connection behavior: ${marker}`);
  }
}

if (inlineScripts.at(-1).includes('let isSoundOn = true')) {
  throw new Error("Legacy sound mute toggle must be replaced by audio device selection");
}

const screenShareMenuIndex = html.indexOf('id="screenShareMenuItem"');
const manageMenuIndex = html.indexOf('id="manageParticipantsMenuItem"');
if (screenShareMenuIndex < 0 || manageMenuIndex < 0 || screenShareMenuIndex > manageMenuIndex) {
  throw new Error("Screen sharing must be the first room menu action");
}
for (const marker of [
  "screenShareViewer.id = 'screenShareViewer'",
  'id="screenShareVideo"',
  "Track.Source.ScreenShare",
  "setScreenShareEnabled(",
  "room-menu-card::before",
  "cubic-bezier(.16,1,.3,1)",
  "track.attach(screenShareVideo)",
  "item.card.insertBefore(screenShareViewer, item.card.firstChild)",
  "screen-share-focus",
  "contentHint: 'motion'",
  "frameRate: 40",
  "maxFramerate: 40",
  "maxBitrate: 6500000",
  "maintain-framerate",
  "audio-settings-card::before",
  "remote-participant-card {",
]) {
  if (!html.includes(marker)) throw new Error(`Missing screen-share / liquid-glass behavior: ${marker}`);
}

process.stdout.write("voice-chat.html syntax, audio devices, screen sharing and liquid-glass menu: OK\\n");

const usernameHtml = readFileSync(new URL("../../username-search.html", import.meta.url), "utf8");
const moduleStart = usernameHtml.indexOf('<script type="module">');
const moduleEnd = usernameHtml.indexOf("</script>", moduleStart);
const usernameModule = moduleStart >= 0 && moduleEnd > moduleStart ? usernameHtml.slice(moduleStart + '<script type="module">'.length, moduleEnd) : "";
if (!usernameModule) throw new Error("No MTProto module found in username-search.html");
const usernameSyntax = spawnSync(process.execPath, ["--check"], { input: usernameModule, encoding: "utf8" });
if (usernameSyntax.status !== 0) throw new Error("username-search.html module syntax error: " + usernameSyntax.stderr);
if (!usernameModule) throw new Error("No MTProto module found in username-search.html");
const syntax = spawnSync(process.execPath, ["--check"], { input: usernameModule[2], encoding: "utf8" });
if (syntax.status !== 0) throw new Error("username-search.html module syntax error: " + syntax.stderr);
for (const marker of [
  "account.checkUsername",
  "auth.sendCode",
  "auth.signIn",
  "auth.checkPassword",
  "RemoteStorage",
  "/api/username/session",
  "5 букв",
  "10 букв",
  "Перевод слов",
]) {
  if (!usernameHtml.includes(marker)) throw new Error("Missing username search behavior: " + marker);
}
process.stdout.write("username-search.html MTProto auth, encrypted storage and search: OK\\n");
