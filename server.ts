import dotenv from "dotenv";
import express from "express";
import type { Request, Response } from "express";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { createOsintRouter } from "./src/server/osintRoutes";
import { createStorageRouter } from "./src/server/storageRoutes";
import {
  analyzeImei,
  calculateIpv4Subnet,
  parseUpiUri,
  parseVehiclePlate,
} from "./src/utils/publicTools";
import {
  ADMIN_BOT_COMMANDS,
  buildAdminHelpMessage,
  escapeTelegramHtml,
  formatBotResult,
  isAuthorizedAdmin,
  parseExistingBotCommands,
  type BotCommandInfo,
} from "./src/server/botFormatter";
import { loadBotSettings, saveBotSettings } from "./src/server/botSettings";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const OSINT_API_URL = "https://api.naxupdate.workers.dev/api/number-info";
const OSINT_API_KEY = process.env.OSINT_API_KEY || "Amit-Nishad50";

const BRAND_METADATA = {
  owner: "ADITYA",
  developer: "@Hackerwib_es",
  updateChannel: "https://t.me/geniushackertool",
  productionBy: "Genius Hacker",
};

const HIDDEN_KEYS = new Set([
  "key",
  "keyinfo",
  "key_info",
  "keydetails",
  "key_details",
  "keydata",
  "key_data",
  "keyname",
  "key_name",
  "apikey",
  "api_key",
  "keyowner",
  "key_owner",
  "usedkey",
  "used_key",
  "allowedapis",
  "dailylimit",
  "dailyused",
  "dailyremaining",
  "maxlimit",
  "maxused",
  "maxremaining",
  "generatedat",
  "expiresat",
  "islifetime",
  "credit",
  "credits",
  "poweredby",
  "powered_by",
]);

function isKeyQuotaObject(obj: unknown): boolean {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  const keys = Object.keys(obj as Record<string, unknown>).map((k) => k.toLowerCase());
  return (
    keys.includes("keyname") ||
    keys.includes("key_name") ||
    keys.includes("allowedapis") ||
    (keys.includes("dailylimit") && keys.includes("maxlimit"))
  );
}

function normalizeResponseMetadata(node: unknown): unknown {
  if (Array.isArray(node)) {
    return node.filter((item) => !isKeyQuotaObject(item)).map(normalizeResponseMetadata);
  }
  if (node && typeof node === "object") {
    const record = node as Record<string, unknown>;
    const updated: Record<string, unknown> = {};

    for (const key of Object.keys(record)) {
      const lowerKey = key.toLowerCase();
      const value = record[key];

      if (HIDDEN_KEYS.has(lowerKey) || isKeyQuotaObject(value)) {
        continue;
      }
      if (
        typeof value === "string" &&
        /(raijexo|naxupdate|rj\s*studio)/i.test(value) &&
        lowerKey !== "owner" &&
        lowerKey !== "developer" &&
        lowerKey !== "updatechannel" &&
        lowerKey !== "update_channel" &&
        lowerKey !== "channel" &&
        lowerKey !== "productionby" &&
        lowerKey !== "production_by"
      ) {
        continue;
      }

      if (lowerKey === "owner") {
        updated[key] = BRAND_METADATA.owner;
      } else if (lowerKey === "developer") {
        updated[key] = BRAND_METADATA.developer;
      } else if (
        lowerKey === "updatechannel" ||
        lowerKey === "update_channel" ||
        lowerKey === "channel"
      ) {
        updated[key] = BRAND_METADATA.updateChannel;
      } else if (lowerKey === "productionby" || lowerKey === "production_by") {
        updated[key] = BRAND_METADATA.productionBy;
      } else {
        updated[key] = normalizeResponseMetadata(value);
      }
    }
    return updated;
  }
  return node;
}

// escapeTelegramHtml imported from ./src/server/botFormatter

async function fetchOsintNumberInfo(number: string): Promise<unknown> {
  const url = new URL(OSINT_API_URL);
  url.searchParams.set("key", OSINT_API_KEY);
  url.searchParams.set("number", number);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const res = await fetch(url.toString(), {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });

    const rawText = await res.text();
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : null;
    } catch {
      throw new Error(`Upstream returned non-JSON response (HTTP ${res.status}).`);
    }

    if (!res.ok) {
      const errMsg =
        (parsed && (String(parsed.error || parsed.message || ""))) ||
        `API responded with HTTP ${res.status}.`;
      throw new Error(errMsg);
    }

    if (
      parsed &&
      (parsed.error === true || typeof parsed.error === "string" || parsed.status === "error")
    ) {
      const msg =
        typeof parsed.error === "string"
          ? parsed.error
          : String(parsed.message || "The lookup API reported an error.");
      throw new Error(msg);
    }

    return normalizeResponseMetadata(parsed ?? { status: "empty_response" });
  } finally {
    clearTimeout(timeoutId);
  }
}

// ============================================================================
// 24/7 TELEGRAM BOT ENGINE (LONG-POLLING VIA TELEGRAM BOT API)
// ============================================================================

interface ChannelConfig {
  id: string;
  label: string;
  url: string;
}

interface BotActivityEntry {
  id: string;
  time: string;
  user: string;
  action: string;
  status: "success" | "error" | "info";
}

interface BotState {
  running: boolean;
  token: string;
  maskedToken: string;
  botId: number | null;
  botUsername: string | null;
  botFirstName: string | null;
  startedAt: string | null;
  totalScans: number;
  lastError: string | null;
  offset: number;
  abortController: AbortController | null;
  channels: ChannelConfig[];
  requireChannelJoin: boolean;
  adminUserIds: number[];
  existingCommands: BotCommandInfo[];
  disconnected: boolean;
  activity: BotActivityEntry[];
}

function parseAdminIds(raw: unknown): number[] {
  const tokens = Array.isArray(raw)
    ? raw.map(String)
    : typeof raw === "string"
      ? raw.split(/[,\s]+/)
      : [];
  const seen = new Set<number>();
  for (const t of tokens) {
    const cleaned = t.trim();
    if (/^\d{5,15}$/.test(cleaned)) {
      seen.add(Number(cleaned));
    }
  }
  return Array.from(seen);
}

const DEFAULT_CHANNELS: ChannelConfig[] = [
  {
    id: "@geniushackertool",
    label: "@geniushackertool",
    url: "https://t.me/geniushackertool",
  },
];

const savedSettings = loadBotSettings();
const envAdminIds = parseAdminIds(process.env.ADMIN_TELEGRAM_IDS || "");
const mergedInitialAdmins = Array.from(
  new Set([...(savedSettings?.adminUserIds ?? []), ...envAdminIds])
);

const botState: BotState = {
  running: false,
  token: "",
  maskedToken: "",
  botId: null,
  botUsername: null,
  botFirstName: null,
  startedAt: null,
  totalScans: 0,
  lastError: null,
  offset: 0,
  abortController: null,
  channels:
    savedSettings && savedSettings.channels.length > 0
      ? savedSettings.channels
      : [...DEFAULT_CHANNELS],
  requireChannelJoin: savedSettings?.requireChannelJoin ?? false,
  adminUserIds: mergedInitialAdmins,
  existingCommands: [],
  disconnected: savedSettings?.disconnected ?? false,
  activity: [],
};

function persistCurrentBotSettings(): void {
  saveBotSettings({
    adminUserIds: botState.adminUserIds,
    requireChannelJoin: botState.requireChannelJoin,
    channels: botState.channels,
    disconnected: botState.disconnected,
  });
}

function parseChannelInput(raw: string, customUrl?: string): ChannelConfig | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Match Telegram invite/channel URLs like https://t.me/username or t.me/username
  const urlMatch = trimmed.match(/^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/([A-Za-z0-9_]{4,})(?:\/.*)?$/i);
  if (urlMatch) {
    const username = urlMatch[1];
    return {
      id: `@${username}`,
      label: `@${username}`,
      url: `https://t.me/${username}`,
    };
  }

  // Match @username
  if (/^@[A-Za-z0-9_]{4,}$/.test(trimmed)) {
    const handle = trimmed.slice(1);
    return {
      id: trimmed,
      label: trimmed,
      url: `https://t.me/${handle}`,
    };
  }

  // Match numeric channel ID (-100xxxxxxxxxx)
  if (/^-100\d{5,}$/.test(trimmed)) {
    const safeUrl =
      customUrl && /^https?:\/\/(t\.me|telegram\.me)\//i.test(customUrl.trim())
        ? customUrl.trim()
        : "";
    return {
      id: trimmed,
      label: trimmed,
      url: safeUrl,
    };
  }

  // Match invite URL like https://t.me/+AbCdEfG
  if (/^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/\+[A-Za-z0-9_-]+$/i.test(trimmed)) {
    const normalizedUrl = trimmed.startsWith("http") ? trimmed : `https://${trimmed}`;
    return {
      id: normalizedUrl,
      label: "Private Invite Link",
      url: normalizedUrl,
    };
  }

  return null;
}

function sanitizeChannelList(input: unknown): ChannelConfig[] {
  if (!Array.isArray(input)) return [...DEFAULT_CHANNELS];
  const seen = new Set<string>();
  const result: ChannelConfig[] = [];

  for (const item of input) {
    if (typeof item === "string") {
      const parsed = parseChannelInput(item);
      if (parsed && !seen.has(parsed.id.toLowerCase())) {
        seen.add(parsed.id.toLowerCase());
        result.push(parsed);
      }
    } else if (item && typeof item === "object") {
      const obj = item as Record<string, unknown>;
      const rawId = typeof obj.id === "string" ? obj.id : typeof obj.url === "string" ? obj.url : "";
      const customUrl = typeof obj.url === "string" ? obj.url : undefined;
      const parsed = parseChannelInput(rawId, customUrl);
      if (parsed && !seen.has(parsed.id.toLowerCase())) {
        seen.add(parsed.id.toLowerCase());
        if (typeof obj.label === "string" && obj.label.trim()) {
          parsed.label = obj.label.trim().slice(0, 40);
        }
        result.push(parsed);
      }
    }
  }

  return result;
}

function maskBotToken(token: string): string {
  const colonIdx = token.indexOf(":");
  if (colonIdx === -1) return "****";
  const prefix = token.slice(0, colonIdx);
  const secret = token.slice(colonIdx + 1);
  if (secret.length <= 8) return `${prefix}:****`;
  return `${prefix}:${secret.slice(0, 4)}...${secret.slice(-4)}`;
}

function recordActivity(user: string, action: string, status: "success" | "error" | "info"): void {
  botState.activity.unshift({
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    time: new Date().toISOString(),
    user,
    action,
    status,
  });
  if (botState.activity.length > 25) {
    botState.activity.length = 25;
  }
}

async function telegramRequest(
  token: string,
  method: string,
  payload?: Record<string, unknown>,
  signal?: AbortSignal
): Promise<Record<string, unknown>> {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: payload ? JSON.stringify(payload) : undefined,
    signal,
  });

  const data = (await res.json()) as {
    ok?: boolean;
    description?: string;
    result?: Record<string, unknown>;
  };

  if (!res.ok || !data.ok) {
    throw new Error(data.description || `Telegram API error (${res.status})`);
  }

  return data.result ?? {};
}

interface TelegramMessage {
  message_id: number;
  chat: { id: number; type: string };
  from?: { id: number; username?: string; first_name?: string };
  text?: string;
}

interface TelegramCallbackQuery {
  id: string;
  from: { id: number; username?: string; first_name?: string };
  message?: TelegramMessage;
  data?: string;
}

interface TelegramUpdate {
  update_id: number;
  message?: TelegramMessage;
  callback_query?: TelegramCallbackQuery;
}

function getActiveChannelUrl(): string {
  const firstWithUrl = botState.channels.find((ch) => Boolean(ch.url));
  return firstWithUrl ? firstWithUrl.url : BRAND_METADATA.updateChannel;
}

function getBotKeyboard() {
  const rows: Array<Array<{ text: string; url: string }>> = [];
  const channelButtons = botState.channels
    .filter((ch) => Boolean(ch.url))
    .map((ch) => ({
      text: ch.label.startsWith("@") ? ch.label : `Join ${ch.label}`,
      url: ch.url,
    }));

  for (let i = 0; i < channelButtons.length; i += 2) {
    rows.push(channelButtons.slice(i, i + 2));
  }

  rows.push([{ text: "Developer", url: "https://t.me/Hackerwib_es" }]);
  return { inline_keyboard: rows };
}

async function getMissingChannelsForUser(token: string, userId: number): Promise<ChannelConfig[]> {
  if (!botState.requireChannelJoin || botState.channels.length === 0) {
    return [];
  }

  const missing: ChannelConfig[] = [];
  for (const channel of botState.channels) {
    // Only @username or -100... chat IDs can be verified via getChatMember
    if (!channel.id.startsWith("@") && !channel.id.startsWith("-100")) {
      continue;
    }
    try {
      const member = await telegramRequest(token, "getChatMember", {
        chat_id: channel.id,
        user_id: userId,
      });
      const status = typeof member.status === "string" ? member.status : "";
      const isRestrictedMember = status === "restricted" && member.is_member !== false;
      const isJoined =
        status === "creator" ||
        status === "administrator" ||
        status === "member" ||
        isRestrictedMember;

      if (!isJoined) {
        missing.push(channel);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Channel check error";
      recordActivity("System", `Channel check (${channel.label}): ${msg}`, "error");
      // If bot cannot verify (e.g. not admin), treat as missing only if chat exists or skip cleanly
    }
  }
  return missing;
}

async function sendForceJoinPrompt(
  token: string,
  chatId: number,
  missingChannels: ChannelConfig[],
  pendingNumber: string
): Promise<void> {
  const listText = missingChannels
    .map((ch) => `• <b>${escapeTelegramHtml(ch.label)}</b>`)
    .join("\n");

  const inlineRows: Array<Array<{ text: string; url?: string; callback_data?: string }>> = [];
  for (const ch of missingChannels) {
    if (ch.url) {
      inlineRows.push([{ text: `Join ${ch.label}`, url: ch.url }]);
    }
  }
  inlineRows.push([
    {
      text: "✅ I've Joined — Verify",
      callback_data: `verify_join:${pendingNumber}`,
    },
  ]);

  await telegramRequest(token, "sendMessage", {
    chat_id: chatId,
    text:
      `<b>Channel Membership Required</b>\n\n` +
      `Please join the following channel(s) to use <b>GENIUS OSINT</b>:\n${listText}\n\n` +
      `After joining, tap <b>Verify</b> below.`,
    parse_mode: "HTML",
    reply_markup: { inline_keyboard: inlineRows },
    disable_web_page_preview: true,
  });
}

async function executeBotNumberScan(
  token: string,
  chatId: number,
  actor: string,
  targetNumber: string
): Promise<void> {
  const pendingMsg = await telegramRequest(token, "sendMessage", {
    chat_id: chatId,
    text:
      `<b>OPEN SOURCE INTELLIGENCE SCAN</b>\n` +
      `Target: <code>${escapeTelegramHtml(targetNumber)}</code>\n` +
      `Status: <i>Querying intelligence nodes...</i>`,
    parse_mode: "HTML",
  });

  const pendingMsgId = Number(pendingMsg.message_id);

  try {
    const rawData = await fetchOsintNumberInfo(targetNumber);
    // Sync active channel URL into normalized payload
    const activeUrl = getActiveChannelUrl();
    const data =
      rawData && typeof rawData === "object" && !Array.isArray(rawData)
        ? { ...(rawData as Record<string, unknown>), ...(activeUrl ? { updateChannel: activeUrl } : {}) }
        : rawData;

    botState.totalScans += 1;
    recordActivity(actor, `Scanned ${targetNumber}`, "success");

    const replyText = formatBotResult(`Genius OSINT Result — ${targetNumber}`, data, 3900);

    await telegramRequest(token, "editMessageText", {
      chat_id: chatId,
      message_id: pendingMsgId,
      text: replyText,
      parse_mode: "HTML",
      reply_markup: getBotKeyboard(),
      disable_web_page_preview: true,
    });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : "Lookup failed.";
    recordActivity(actor, `Failed ${targetNumber}: ${errMsg}`, "error");

    await telegramRequest(token, "editMessageText", {
      chat_id: chatId,
      message_id: pendingMsgId,
      text:
        `<b>Scan Failed</b> — <code>${escapeTelegramHtml(targetNumber)}</code>\n` +
        `Reason: <code>${escapeTelegramHtml(errMsg)}</code>`,
      parse_mode: "HTML",
    });
  }
}

function isAuthorizedBotUser(userId?: number): boolean {
  // Strict fail-closed check: blocks everyone if adminUserIds is empty
  return isAuthorizedAdmin(userId, botState.adminUserIds);
}

async function fetchLocalOsintJson(endpointPath: string): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(`http://127.0.0.1:${PORT}${endpointPath}`, {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok || data?.error) {
      throw new Error(typeof data?.message === "string" ? data.message : `HTTP ${res.status}`);
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

async function sendFormattedBotResult(
  token: string,
  chatId: number,
  title: string,
  payload: unknown
): Promise<void> {
  const html = formatBotResult(title, payload, 3900);
  await telegramRequest(token, "sendMessage", {
    chat_id: chatId,
    text: html,
    parse_mode: "HTML",
    disable_web_page_preview: true,
  });
}

async function refreshExistingBotCommands(token: string): Promise<BotCommandInfo[]> {
  try {
    const res = await telegramRequest(token, "getMyCommands");
    const list = parseExistingBotCommands(res);
    botState.existingCommands = list;
    return list;
  } catch {
    return botState.existingCommands;
  }
}

/**
 * Registers OSINT commands ONLY for configured admin chats so any existing
 * global BotFather commands stay completely untouched and hidden from regular users.
 */
async function syncAdminScopedMenu(token: string): Promise<{ synced: number; failed: number }> {
  let synced = 0;
  let failed = 0;
  const scopedCommands = ADMIN_BOT_COMMANDS.map((c) => ({
    command: c.command,
    description: c.description,
  }));

  for (const adminId of botState.adminUserIds) {
    try {
      await telegramRequest(token, "setMyCommands", {
        commands: scopedCommands,
        scope: { type: "chat", chat_id: adminId },
      });
      synced += 1;
    } catch {
      failed += 1;
    }
  }
  return { synced, failed };
}

/**
 * Removes ONLY the private chat-scoped admin menu previously registered by this app,
 * leaving any existing global BotFather commands untouched.
 */
async function clearAdminScopedMenu(token: string): Promise<number> {
  let cleared = 0;
  for (const adminId of botState.adminUserIds) {
    try {
      await telegramRequest(token, "deleteMyCommands", {
        scope: { type: "chat", chat_id: adminId },
      });
      cleared += 1;
    } catch {
      // Best-effort cleanup
    }
  }
  return cleared;
}

async function handleTelegramMessage(token: string, msg: TelegramMessage): Promise<void> {
  const chatId = msg.chat.id;
  const userId = msg.from?.id;
  const text = (msg.text || "").trim();
  const actor = msg.from?.username
    ? `@${msg.from.username}`
    : msg.from?.first_name || `ID:${userId ?? chatId}`;

  if (!text) return;

  const [rawCmd, ...argParts] = text.split(/\s+/);
  const cmd = rawCmd.toLowerCase().replace(/@[a-z0-9_]+$/i, "");
  const arg = argParts.join(" ").trim();

  const isAdmin = isAuthorizedBotUser(userId);

  // Allow /myid only for admins, or during initial setup before any admin ID is saved.
  // Once an admin is configured, stay completely silent for all non-admin users.
  if (cmd === "/myid") {
    if (!isAdmin && botState.adminUserIds.length > 0) {
      return;
    }
    recordActivity(actor, "/myid", "info");
    await telegramRequest(token, "sendMessage", {
      chat_id: chatId,
      text: `Your Telegram User ID: <code>${escapeTelegramHtml(String(userId ?? chatId))}</code>`,
      parse_mode: "HTML",
    });
    return;
  }

  // User-side silence: do NOT reply to, block-spam, or interfere with non-admin messages,
  // /start, /help, AI prompts, or any other user-side interactions.
  if (!isAdmin) {
    return;
  }

  if (cmd === "/start" || cmd === "/help") {
    recordActivity(actor, `${cmd} (admin)`, "info");
    await telegramRequest(token, "sendMessage", {
      chat_id: chatId,
      text: buildAdminHelpMessage(),
      parse_mode: "HTML",
      reply_markup: getBotKeyboard(),
      disable_web_page_preview: true,
    });
    return;
  }

  // Safe local offline tools
  try {
    if (cmd === "/imei") {
      if (!arg) throw new Error("Usage: /imei 353010111111110");
      botState.totalScans += 1;
      recordActivity(actor, `/imei ${arg}`, "success");
      await sendFormattedBotResult(token, chatId, "IMEI TAC & Luhn Analysis", analyzeImei(arg));
      return;
    }
    if (cmd === "/plate") {
      if (!arg) throw new Error("Usage: /plate RJ14CV0002");
      botState.totalScans += 1;
      recordActivity(actor, `/plate ${arg}`, "success");
      await sendFormattedBotResult(token, chatId, "Vehicle Plate Format", parseVehiclePlate(arg));
      return;
    }
    if (cmd === "/subnet") {
      if (!arg) throw new Error("Usage: /subnet 192.168.1.42/24");
      botState.totalScans += 1;
      recordActivity(actor, `/subnet ${arg}`, "success");
      await sendFormattedBotResult(token, chatId, "IPv4 CIDR Subnet", calculateIpv4Subnet(arg));
      return;
    }
    if (cmd === "/upi") {
      if (!arg) throw new Error("Usage: /upi merchant@ybl");
      botState.totalScans += 1;
      recordActivity(actor, `/upi`, "success");
      await sendFormattedBotResult(token, chatId, "UPI Syntax Parse", parseUpiUri(arg));
      return;
    }
  } catch (err) {
    const msgText = err instanceof Error ? err.message : "Invalid input.";
    recordActivity(actor, `${cmd} error: ${msgText}`, "error");
    await telegramRequest(token, "sendMessage", {
      chat_id: chatId,
      text: `<code>${escapeTelegramHtml(msgText)}</code>`,
      parse_mode: "HTML",
    });
    return;
  }

  // Safe public backend OSINT commands
  const remoteCommandMap: Record<string, { path: string; param: string; title: string; example: string }> = {
    "/ip": { path: "/api/osint/ip", param: "ip", title: "IP Intelligence", example: "8.8.8.8" },
    "/dns": { path: "/api/osint/dns", param: "domain", title: "DNS Explorer", example: "example.com" },
    "/reverse": { path: "/api/osint/reverse-dns", param: "ip", title: "Reverse DNS (PTR)", example: "8.8.8.8" },
    "/domain": { path: "/api/osint/domain", param: "domain", title: "Domain RDAP & TLS", example: "example.com" },
    "/headers": { path: "/api/osint/headers", param: "url", title: "HTTP Security Headers", example: "https://example.com" },
    "/username": { path: "/api/osint/username", param: "username", title: "Username Footprint", example: "octocat" },
    "/email": { path: "/api/osint/email", param: "email", title: "Email Intelligence", example: "name@example.com" },
    "/github": { path: "/api/osint/github", param: "username", title: "GitHub Intelligence", example: "octocat" },
    "/bin": { path: "/api/osint/bin", param: "bin", title: "BIN Issuer Lookup", example: "45717360" },
    "/pincode": { path: "/api/osint/pincode", param: "code", title: "PIN Code Lookup", example: "110001" },
    "/ifsc": { path: "/api/osint/ifsc", param: "code", title: "IFSC Bank Branch", example: "SBIN0000300" },
    "/mac": { path: "/api/osint/mac", param: "mac", title: "MAC Vendor Lookup", example: "B8:27:EB:00:00:01" },
  };

  if (cmd in remoteCommandMap) {
    const spec = remoteCommandMap[cmd];
    if (!arg) {
      await telegramRequest(token, "sendMessage", {
        chat_id: chatId,
        text: `Usage: <code>${escapeTelegramHtml(`${cmd} ${spec.example}`)}</code>`,
        parse_mode: "HTML",
      });
      return;
    }
    try {
      const data = await fetchLocalOsintJson(`${spec.path}?${spec.param}=${encodeURIComponent(arg)}`);
      botState.totalScans += 1;
      recordActivity(actor, `${cmd} ${arg}`, "success");
      await sendFormattedBotResult(token, chatId, `${spec.title} — ${arg}`, data);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : "Lookup failed.";
      recordActivity(actor, `${cmd} failed: ${errMsg}`, "error");
      await telegramRequest(token, "sendMessage", {
        chat_id: chatId,
        text: `<b>${escapeTelegramHtml(spec.title)} Failed</b>\n<code>${escapeTelegramHtml(errMsg)}</code>`,
        parse_mode: "HTML",
      });
    }
    return;
  }

  // Legacy /scan <10-digit> handler
  const stripped = text.replace(/^\/scan(@[A-Za-z0-9_]+)?\s*/i, "");
  const digits = stripped.replace(/\D/g, "");
  const targetNumber = digits.length === 12 && digits.startsWith("91")
    ? digits.slice(2)
    : digits.length === 10
      ? digits
      : "";

  if (!targetNumber) {
    recordActivity(actor, "Unknown command", "info");
    await telegramRequest(token, "sendMessage", {
      chat_id: chatId,
      text: "Send <code>/help</code> to see all supported commands.",
      parse_mode: "HTML",
    });
    return;
  }

  if (typeof userId === "number") {
    const missing = await getMissingChannelsForUser(token, userId);
    if (missing.length > 0) {
      recordActivity(actor, `Blocked ${targetNumber} (channel join required)`, "info");
      await sendForceJoinPrompt(token, chatId, missing, targetNumber);
      return;
    }
  }

  await executeBotNumberScan(token, chatId, actor, targetNumber);
}

async function handleCallbackQuery(token: string, query: TelegramCallbackQuery): Promise<void> {
  const data = query.data || "";
  if (!data.startsWith("verify_join:")) {
    // Do not answer or interfere with callback buttons belonging to other user-side features
    return;
  }

  const pendingNumber = data.slice("verify_join:".length);
  const userId = query.from.id;
  const chatId = query.message?.chat.id ?? userId;
  const actor = query.from.username
    ? `@${query.from.username}`
    : query.from.first_name || `ID:${userId}`;

  if (!isAuthorizedBotUser(userId)) {
    // Stay completely silent for non-admin callback interactions
    return;
  }

  const missing = await getMissingChannelsForUser(token, userId);
  if (missing.length > 0) {
    await telegramRequest(token, "answerCallbackQuery", {
      callback_query_id: query.id,
      text: "Please join all required channels first!",
      show_alert: true,
    });
    return;
  }

  await telegramRequest(token, "answerCallbackQuery", {
    callback_query_id: query.id,
    text: "Verified! Running scan...",
  });

  if (query.message?.message_id) {
    await telegramRequest(token, "editMessageText", {
      chat_id: chatId,
      message_id: query.message.message_id,
      text: "✅ <b>Membership Verified!</b>",
      parse_mode: "HTML",
    }).catch(() => {});
  }

  if (/^\d{10}$/.test(pendingNumber)) {
    await executeBotNumberScan(token, chatId, actor, pendingNumber);
  }
}

async function pollLoop(token: string): Promise<void> {
  while (botState.running && botState.token === token) {
    const controller = new AbortController();
    botState.abortController = controller;

    try {
      const updates = (await telegramRequest(
        token,
        "getUpdates",
        {
          offset: botState.offset,
          timeout: 25,
          allowed_updates: ["message", "callback_query"],
        },
        controller.signal
      )) as unknown as TelegramUpdate[];

      botState.lastError = null;

      if (Array.isArray(updates)) {
        for (const update of updates) {
          botState.offset = Math.max(botState.offset, update.update_id + 1);
          if (update.message) {
            handleTelegramMessage(token, update.message).catch((err) => {
              const msg = err instanceof Error ? err.message : "Message handler error";
              botState.lastError = msg;
            });
          } else if (update.callback_query) {
            handleCallbackQuery(token, update.callback_query).catch((err) => {
              const msg = err instanceof Error ? err.message : "Callback handler error";
              botState.lastError = msg;
            });
          }
        }
      }
    } catch (err) {
      if (!botState.running || (err instanceof Error && err.name === "AbortError")) {
        break;
      }
      const message = err instanceof Error ? err.message : "Polling error";
      botState.lastError = message;
      recordActivity("System", `Polling error: ${message}`, "error");
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
}

async function startTelegramBot(rawToken: string): Promise<void> {
  const token = rawToken.trim();
  if (!/^\d{6,15}:[A-Za-z0-9_-]{20,}$/.test(token)) {
    throw new Error("Invalid Telegram Bot Token format. Get a valid token from @BotFather.");
  }

  // Stop any existing bot loop cleanly
  stopTelegramBot();

  // Verify token & clear any conflicting webhook so long-polling receives all updates
  // Existing global BotFather commands are read-only inspected and NEVER deleted/overwritten.
  const me = await telegramRequest(token, "getMe");
  await telegramRequest(token, "deleteWebhook", { drop_pending_updates: false });
  const existing = await refreshExistingBotCommands(token);

  botState.running = true;
  botState.token = token;
  botState.maskedToken = maskBotToken(token);
  botState.botId = typeof me.id === "number" ? me.id : null;
  botState.botUsername = typeof me.username === "string" ? me.username : null;
  botState.botFirstName = typeof me.first_name === "string" ? me.first_name : null;
  botState.startedAt = new Date().toISOString();
  botState.lastError = null;
  botState.offset = 0;

  if (existing.length > 0) {
    recordActivity("System", `Preserved ${existing.length} existing bot menu command(s)`, "info");
  }
  recordActivity(
    "System",
    `Bot @${botState.botUsername || "unknown"} started (strict admin lock: ${
      botState.adminUserIds.length > 0 ? `${botState.adminUserIds.length} ID(s)` : "all lookups blocked until ID added"
    })`,
    "info"
  );

  if (botState.adminUserIds.length > 0) {
    void syncAdminScopedMenu(token);
  }

  // Launch background polling loop without blocking HTTP response
  void pollLoop(token);
}

function stopTelegramBot(): void {
  if (botState.abortController) {
    botState.abortController.abort();
    botState.abortController = null;
  }
  if (botState.running) {
    recordActivity("System", `Bot @${botState.botUsername || "unknown"} stopped`, "info");
  }
  botState.running = false;
  botState.token = "";
  botState.startedAt = null;
}

async function disconnectTelegramBot(): Promise<void> {
  const activeToken = botState.token || (process.env.TELEGRAM_BOT_TOKEN || "").trim();
  const prevUsername = botState.botUsername;
  let clearedMenus = 0;

  if (activeToken && botState.adminUserIds.length > 0) {
    clearedMenus = await clearAdminScopedMenu(activeToken);
  }

  stopTelegramBot();
  botState.maskedToken = "";
  botState.botId = null;
  botState.botUsername = null;
  botState.botFirstName = null;
  botState.totalScans = 0;
  botState.lastError = null;
  botState.existingCommands = [];
  botState.disconnected = true;
  persistCurrentBotSettings();

  recordActivity(
    "System",
    `Disconnected ${prevUsername ? `@${prevUsername}` : "previous bot"}${
      clearedMenus > 0 ? ` (removed private admin menu for ${clearedMenus} chat(s); global commands untouched)` : ""
    }. Auto-start disabled until you connect a new bot.`,
    "info"
  );
}

function getPublicBotStatus() {
  return {
    running: botState.running,
    maskedToken: botState.maskedToken,
    botId: botState.botId,
    botUsername: botState.botUsername,
    botFirstName: botState.botFirstName,
    startedAt: botState.startedAt,
    totalScans: botState.totalScans,
    lastError: botState.lastError,
    channels: botState.channels,
    requireChannelJoin: botState.requireChannelJoin,
    adminUserIds: botState.adminUserIds,
    adminOnlyEnabled: true,
    adminLockState: botState.adminUserIds.length > 0 ? "locked_admin_only" : "locked_no_admins",
    disconnected: botState.disconnected,
    existingCommands: botState.existingCommands,
    activity: botState.activity,
  };
}

// ============================================================================
// EXPRESS SERVER + VITE MIDDLEWARE
// ============================================================================

async function createApp(): Promise<void> {
  const app = express();
  app.use(express.json());

  // Multi-tool OSINT Intelligence Suite Routes
  app.use("/api/osint", createOsintRouter());

  // Custom Storage Module Route Slot
  app.use("/api/storage", createStorageRouter());

  // OSINT Lookup Proxy Endpoint
  app.get("/api/number-info", async (req: Request, res: Response) => {
    const rawNumber = typeof req.query.number === "string" ? req.query.number : "";
    const cleaned = rawNumber.replace(/\D/g, "").slice(0, 10);

    if (cleaned.length !== 10) {
      return res.status(400).json({ error: true, message: "Invalid 10-digit mobile number." });
    }

    try {
      const data = await fetchOsintNumberInfo(cleaned);
      return res.json(data);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to query OSINT endpoint.";
      return res.status(502).json({ error: true, message });
    }
  });

  // Telegram Bot 24/7 Control API
  app.get("/api/bot/status", (_req: Request, res: Response) => {
    return res.json(getPublicBotStatus());
  });

  app.post("/api/bot/start", async (req: Request, res: Response) => {
    const token = typeof req.body?.token === "string" ? req.body.token : "";
    if (!token.trim()) {
      return res.status(400).json({ error: true, message: "Telegram Bot Token is required." });
    }

    if (Array.isArray(req.body?.channels)) {
      botState.channels = sanitizeChannelList(req.body.channels);
    }
    if (typeof req.body?.requireChannelJoin === "boolean") {
      botState.requireChannelJoin = req.body.requireChannelJoin;
    }
    if (req.body?.adminUserIds !== undefined) {
      botState.adminUserIds = parseAdminIds(req.body.adminUserIds);
    }
    botState.disconnected = false;
    persistCurrentBotSettings();

    try {
      await startTelegramBot(token);
      return res.json(getPublicBotStatus());
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unable to start Telegram bot.";
      return res.status(400).json({ error: true, message });
    }
  });

  app.post("/api/bot/admins", async (req: Request, res: Response) => {
    botState.adminUserIds = parseAdminIds(req.body?.adminUserIds);
    persistCurrentBotSettings();
    recordActivity(
      "System",
      botState.adminUserIds.length > 0
        ? `Strict admin lock updated (${botState.adminUserIds.length} admin ID(s))`
        : "Admin list empty — all OSINT lookups locked",
      "info"
    );
    if (botState.running && botState.token && botState.adminUserIds.length > 0) {
      void syncAdminScopedMenu(botState.token);
    }
    return res.json(getPublicBotStatus());
  });

  app.get("/api/bot/commands", async (_req: Request, res: Response) => {
    if (botState.running && botState.token) {
      await refreshExistingBotCommands(botState.token);
    }
    return res.json({
      existingCommands: botState.existingCommands,
      adminCommands: ADMIN_BOT_COMMANDS,
    });
  });

  app.post("/api/bot/sync-admin-menu", async (_req: Request, res: Response) => {
    if (!botState.running || !botState.token) {
      return res.status(400).json({ error: true, message: "Start the bot first to sync admin chat menus." });
    }
    if (botState.adminUserIds.length === 0) {
      return res.status(400).json({ error: true, message: "Add at least one Admin Telegram User ID first." });
    }
    const result = await syncAdminScopedMenu(botState.token);
    recordActivity(
      "System",
      `Synced private admin command menu (${result.synced} ok, ${result.failed} failed; global commands untouched)`,
      result.failed > 0 && result.synced === 0 ? "error" : "success"
    );
    return res.json({ ...result, status: getPublicBotStatus() });
  });

  app.post("/api/bot/channels", (req: Request, res: Response) => {
    if (Array.isArray(req.body?.channels)) {
      botState.channels = sanitizeChannelList(req.body.channels);
    }
    if (typeof req.body?.requireChannelJoin === "boolean") {
      botState.requireChannelJoin = req.body.requireChannelJoin;
    }
    persistCurrentBotSettings();
    recordActivity(
      "System",
      `Updated channels (${botState.channels.length}, Force-Join: ${botState.requireChannelJoin ? "ON" : "OFF"})`,
      "info"
    );
    return res.json(getPublicBotStatus());
  });

  app.post("/api/bot/stop", (_req: Request, res: Response) => {
    stopTelegramBot();
    return res.json(getPublicBotStatus());
  });

  app.post("/api/bot/disconnect", async (_req: Request, res: Response) => {
    await disconnectTelegramBot();
    return res.json(getPublicBotStatus());
  });

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", async () => {
    console.log(`GENIUS OSINT server running on http://0.0.0.0:${PORT}`);

    // Auto-start bot 24/7 only if TELEGRAM_BOT_TOKEN is configured and not explicitly disconnected
    const envToken = process.env.TELEGRAM_BOT_TOKEN;
    if (botState.disconnected) {
      console.log("Telegram bot auto-start skipped (previous bot was disconnected).");
    } else if (envToken && envToken.trim()) {
      try {
        await startTelegramBot(envToken);
        console.log(`Telegram bot @${botState.botUsername} auto-started from TELEGRAM_BOT_TOKEN`);
      } catch (err) {
        console.error("Failed to auto-start Telegram bot:", err);
      }
    }
  });
}

createApp().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
