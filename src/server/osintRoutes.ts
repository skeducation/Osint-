import { Router, type Response } from "express";
import { isIP } from "node:net";
import { lookup } from "node:dns/promises";

type JsonRecord = Record<string, unknown>;

function value(req: { query: Record<string, unknown> }, key: string): string {
  const raw = req.query[key];
  return typeof raw === "string" ? raw.trim() : "";
}

function fail(res: Response, status: number, message: string) {
  return res.status(status).json({ error: true, message });
}

async function fetchJson(url: string): Promise<unknown> {
  const response = await fetch(url, {
    headers: { accept: "application/json", "user-agent": "Public-OSINT-Tools/1.0" },
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error(`Provider returned HTTP ${response.status}`);
  return response.json();
}

function validDomain(input: string): boolean {
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(input);
}

function isPrivateAddress(ip: string): boolean {
  if (ip.includes(":")) {
    const v = ip.toLowerCase();
    return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80:");
  }
  const p = ip.split(".").map(Number);
  if (p.length !== 4) return true;
  return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || p[0] >= 224;
}

async function requirePublicHost(hostname: string): Promise<void> {
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local")) {
    throw new Error("Private or local hosts are not allowed.");
  }
  const addresses = isIP(hostname)
    ? [{ address: hostname }]
    : await lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some((entry) => isPrivateAddress(entry.address))) {
    throw new Error("Private or local hosts are not allowed.");
  }
}

/** Public network, domain, and reference-data lookups only. */
export function createOsintRouter(): Router {
  const router = Router();

  router.get("/ip", async (req, res) => {
    const ip = value(req, "ip");
    if (!ip || !isIP(ip)) return fail(res, 400, "Provide a valid IPv4 or IPv6 address.");
    if (isPrivateAddress(ip)) return fail(res, 400, "Provide a public IP address.");
    try {
      const data = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`) as JsonRecord;
      if (data.success === false) return fail(res, 404, "IP information was not found.");
      return res.json(data);
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "IP lookup failed.");
    }
  });

  router.get("/dns", async (req, res) => {
    const domain = value(req, "domain").toLowerCase();
    if (!validDomain(domain)) return fail(res, 400, "Provide a valid public domain name.");
    try {
      const types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"];
      const records = await Promise.all(types.map(async (type) => {
        const data = await fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`) as JsonRecord;
        return { type, status: data.Status, answers: data.Answer ?? [] };
      }));
      return res.json({ domain, records });
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "DNS lookup failed.");
    }
  });

  router.get("/reverse-dns", async (req, res) => {
    const ip = value(req, "ip");
    if (!ip || !isIP(ip) || isPrivateAddress(ip)) return fail(res, 400, "Provide a valid public IP address.");
    try {
      const { reverse } = await import("node:dns/promises");
      const hostnames = await reverse(ip);
      return res.json({ ip, hostnames });
    } catch {
      return res.json({ ip, hostnames: [], message: "No PTR record found." });
    }
  });

  router.get("/domain", async (req, res) => {
    const domain = value(req, "domain").toLowerCase();
    if (!validDomain(domain)) return fail(res, 400, "Provide a valid public domain name.");
    try {
      const data = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
      return res.json(data);
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "Domain RDAP lookup failed.");
    }
  });

  router.get("/headers", async (req, res) => {
    const raw = value(req, "url");
    let target: URL;
    try { target = new URL(raw); } catch { return fail(res, 400, "Provide a valid https:// website URL."); }
    if (target.protocol !== "https:" || target.username || target.password) {
      return fail(res, 400, "Only public HTTPS website URLs are accepted.");
    }
    try {
      await requirePublicHost(target.hostname);
      const response = await fetch(target, {
        method: "GET",
        redirect: "manual",
        headers: { "user-agent": "Public-OSINT-Tools/1.0" },
        signal: AbortSignal.timeout(10000),
      });
      const selected = [
        "content-security-policy", "strict-transport-security", "x-content-type-options",
        "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
      ];
      const headers: Record<string, string | null> = {};
      for (const name of selected) headers[name] = response.headers.get(name);
      return res.json({ url: target.origin, status: response.status, headers });
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "Website header inspection failed.");
    }
  });

  router.get("/github", async (req, res) => {
    const username = value(req, "username");
    if (!/^[A-Za-z0-9-]{1,39}$/.test(username)) return fail(res, 400, "Provide a valid public GitHub username.");
    try {
      const data = await fetchJson(`https://api.github.com/users/${encodeURIComponent(username)}`) as JsonRecord;
      return res.json({
        login: data.login, name: data.name, bio: data.bio, company: data.company,
        blog: data.blog, location: data.location, publicRepos: data.public_repos,
        followers: data.followers, following: data.following, createdAt: data.created_at,
        profileUrl: data.html_url,
      });
    } catch (error) {
      return fail(res, 404, error instanceof Error ? error.message : "Public GitHub profile not found.");
    }
  });

  router.get("/pincode", async (req, res) => {
    const code = value(req, "code");
    if (!/^\d{6}$/.test(code)) return fail(res, 400, "Provide a valid 6-digit Indian PIN code.");
    try {
      const data = await fetchJson(`https://api.postalpincode.in/pincode/${code}`);
      return res.json(data);
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "PIN code lookup failed.");
    }
  });

  router.get("/ifsc", async (req, res) => {
    const code = value(req, "code").toUpperCase();
    if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(code)) return fail(res, 400, "Provide a valid IFSC code.");
    try {
      const data = await fetchJson(`https://ifsc.razorpay.com/${encodeURIComponent(code)}`);
      return res.json(data);
    } catch (error) {
      return fail(res, 404, error instanceof Error ? error.message : "IFSC branch record not found.");
    }
  });

  router.get("/mac", async (req, res) => {
    const mac = value(req, "mac").replace(/[:-]/g, "").toUpperCase();
    if (!/^[0-9A-F]{12}$/.test(mac) || (parseInt(mac.slice(0, 2), 16) & 1) !== 0) {
      return fail(res, 400, "Provide a valid unicast MAC address.");
    }
    try {
      const response = await fetch(`https://api.macvendors.com/${mac.slice(0, 6)}`, {
        signal: AbortSignal.timeout(8000),
      });
      if (response.status === 404) return fail(res, 404, "No public vendor record found.");
      if (!response.ok) throw new Error(`Provider returned HTTP ${response.status}`);
      return res.json({ oui: mac.slice(0, 6), vendor: (await response.text()).trim() });
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "MAC vendor lookup failed.");
    }
  });

  // Cross-site account tracing is not exposed. Email checks are limited to
  // syntax and public domain mail configuration; no mailbox existence test.
  router.get("/username", (_req, res) =>
    fail(res, 403, "Cross-site personal account tracing is not available.")
  );
  router.get("/email", async (req, res) => {
    const email = value(req, "email").toLowerCase();
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return fail(res, 400, "Provide a valid email address.");
    }
    const domain = email.split("@").pop() || "";
    if (!validDomain(domain)) return fail(res, 400, "Provide a valid public email domain.");
    try {
      const [mx, txt, dmarc] = await Promise.all([
        fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`),
        fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`),
        fetchJson(`https://dns.google/resolve?name=${encodeURIComponent(`_dmarc.${domain}`)}&type=TXT`),
      ]);
      const mxData = mx as JsonRecord;
      const txtData = txt as JsonRecord;
      const dmarcData = dmarc as JsonRecord;
      const txtAnswers = Array.isArray(txtData.Answer) ? txtData.Answer : [];
      const textRecords = txtAnswers.map((item) => String((item as JsonRecord).data ?? ""));
      return res.json({
        domain,
        syntaxValid: true,
        mailDomainConfigured: Array.isArray(mxData.Answer) && mxData.Answer.length > 0,
        mxRecords: mxData.Answer ?? [],
        spfPublished: textRecords.some((record) => record.toLowerCase().includes("v=spf1")),
        dmarcPublished: Array.isArray(dmarcData.Answer) && dmarcData.Answer.length > 0,
        dmarcRecords: dmarcData.Answer ?? [],
        note: "This checks public domain configuration only; it does not verify whether a mailbox exists or identify its owner.",
      });
    } catch (error) {
      return fail(res, 502, error instanceof Error ? error.message : "Email domain check failed.");
    }
  });
  router.get("/bin", (_req, res) =>
    fail(res, 501, "Card BIN lookup provider is not configured.")
  );

  return router;
}
