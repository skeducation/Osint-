import fs from "node:fs";
import path from "node:path";

export interface BotSettings {
  adminUserIds?: number[];
  requireChannelJoin?: boolean;
  channels?: Array<{ id: string; label: string; url: string }>;
  disconnected?: boolean;
}

const SETTINGS_FILE = path.join(process.cwd(), "data", "bot-settings.json");

export function loadBotSettings(): BotSettings | null {
  try {
    if (!fs.existsSync(SETTINGS_FILE)) return null;
    const parsed: unknown = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
    return parsed && typeof parsed === "object" ? parsed as BotSettings : null;
  } catch {
    return null;
  }
}

export function saveBotSettings(settings: BotSettings): void {
  const directory = path.dirname(SETTINGS_FILE);
  fs.mkdirSync(directory, { recursive: true });
  const temporary = SETTINGS_FILE + ".tmp";
  fs.writeFileSync(temporary, JSON.stringify(settings, null, 2), "utf8");
  fs.renameSync(temporary, SETTINGS_FILE);
}
