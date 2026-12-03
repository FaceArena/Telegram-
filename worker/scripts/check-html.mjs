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

process.stdout.write("voice-chat.html syntax, audio devices, screen sharing and liquid-glass menu: OK\\n");
