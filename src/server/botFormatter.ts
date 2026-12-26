export interface BotCommandInfo {
  command: string;
  description: string;
}

export const ADMIN_BOT_COMMANDS: BotCommandInfo[] = [
  { command: "start", description: "Show admin command help" },
  { command: "help", description: "Show available commands" },
  { command: "myid", description: "Show your Telegram user ID" },
  { command: "ip", description: "Public IP information" },
  { command: "dns", description: "DNS records for a domain" },
  { command: "reverse", description: "Reverse DNS for an IP" },
  { command: "domain", description: "Public domain registration and TLS information" },
  { command: "headers", description: "Inspect public website security headers" },
  { command: "username", description: "Public username footprint" },
  { command: "email", description: "Email-domain and public exposure checks" },
  { command: "github", description: "Public GitHub profile information" },
  { command: "bin", description: "Public card BIN issuer information" },
  { command: "pincode", description: "Postal PIN code information" },
  { command: "ifsc", description: "Public bank branch information" },
  { command: "mac", description: "MAC address vendor information" },
  { command: "imei", description: "IMEI format and checksum analysis" },
  { command: "plate", description: "Vehicle plate format parsing" },
  { command: "subnet", description: "IPv4 subnet calculation" },
  { command: "upi", description: "Parse a UPI payment URI" },
];

export function escapeTelegramHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function isAuthorizedAdmin(userId: number | undefined, adminIds: number[]): boolean {
  return typeof userId === "number" && adminIds.includes(userId);
}

export function parseExistingBotCommands(value: unknown): BotCommandInfo[] {
  const list = Array.isArray(value) ? value : (value && typeof value === "object" && Array.isArray((value as any).commands) ? (value as any).commands : []);
  return list.filter((item: any) => item && typeof item.command === "string" && typeof item.description === "string")
    .map((item: any) => ({ command: item.command, description: item.description }));
}

export function buildAdminHelpMessage(): string {
  const lines = ADMIN_BOT_COMMANDS.map((item) => `<code>/${escapeTelegramHtml(item.command)}</code> — ${escapeTelegramHtml(item.description)}`);
  return `<b>GENIUS OSINT — Admin Commands</b>\n\n${lines.join("\n")}\n\n<i>Use each command followed by its required public value.</i>`;
}

export function formatBotResult(title: string, payload: unknown, maxLength = 3900): string {
  const safeTitle = escapeTelegramHtml(title);
  let body: string;
  try {
    body = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) ?? String(payload);
  } catch {
    body = String(payload);
  }
  const escaped = escapeTelegramHtml(body);
  const result = `<b>${safeTitle}</b>\n<pre>${escaped}</pre>`;
  return result.length <= maxLength ? result : result.slice(0, Math.max(0, maxLength - 24)) + "\n… (truncated)</pre>";
}
