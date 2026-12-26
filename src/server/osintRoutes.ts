import { Router, type Request, type Response } from "express";
import { isIP } from "node:net";
import { reverse } from "node:dns/promises";

type JsonRecord = Record<string, unknown>;

function sendError(res: Response, status: number, message: string) {
  return res.status(status).json({ error: true, message });
}

function queryValue(req: Request, key: string): string {
  const value = req.query[key];
  return typeof value === "string" ? value.trim() : "";
}

async function fetchJson(url: string, timeoutMs = 10000): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": "GeniusOSINT/1.0" },
      signal: controller.signal,
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(`Upstream service returned HTTP ${response.status}`);
    }
    return body;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Public, non-personal OSINT endpoints used by the Telegram command handlers.
 * Only public network/domain metadata is exposed here.
 */
export function createOsintRouter(): Router {
  const router = Router();

  router.get("/ip", async (req, res) => {
    const ip = queryValue(req, "ip");
    if (!ip || !isIP(ip)) return sendError(res, 400, "Provide a valid IPv4 or IPv6 address.");
    try {
      const result = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`);
      const data = result as JsonRecord;
      if (data.success === false) return sendError(res, 404, "IP information was not found.");
      return res.json(data);
    } catch (error) {
      return sendError(res, 502, error instanceof Error ? error.message : "IP lookup failed.");
    }
  });

  router.get("/dns", async (req, res) => {
    const domain = queryValue(req, "domain").toLowerCase();
    if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$/.test(domain)) {
      return sendError(res, 400, "Provide a valid public domain name.");
    }
    try {
      const types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"];
      const answers = await Promise.all(types.map(async (type) => {
        const result = await fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`) as JsonRecord;
        return { type, status: result.Status, answers: result.Answer ?? [] };
      }));
      return res.json({ domain, records: answers });
    } catch (error) {
      return sendError(res, 502, error instanceof Error ? error.message : "DNS lookup failed.");
    }
  });

  router.get("/reverse-dns", async (req, res) => {
    const ip = queryValue(req, "ip");
    if (!ip || !isIP(ip)) return sendError(res, 400, "Provide a valid IPv4 or IPv6 address.");
    try {
      const hostnames = await reverse(ip);
      return res.json({ ip, hostnames });
    } catch {
      return res.json({ ip, hostnames: [], message: "No PTR record found." });
    }
  });

  router.get("/domain", async (req, res) => {
    const domain = queryValue(req, "domain").toLowerCase();
    if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$/.test(domain)) {
      return sendError(res, 400, "Provide a valid public domain name.");
    }
    try {
      const result = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
      return res.json(result);
    } catch (error) {
      return sendError(res, 502, error instanceof Error ? error.message : "Domain RDAP lookup failed.");
    }
  });

  // These paths are retained as explicit, safe responses until their original
  // provider contracts can be recovered; no private-person enrichment is attempted.
  for (const route of ["/headers", "/username", "/email", "/github", "/bin", "/pincode", "/ifsc", "/mac"]) {
    router.get(route, (_req, res) =>
      sendError(res, 501, "This public lookup provider is not configured in this repository.")
    );
  }

  return router;
}
