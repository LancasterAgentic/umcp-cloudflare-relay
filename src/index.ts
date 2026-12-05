import { DurableObject } from "cloudflare:workers";

export interface Env {
  RELAY_LOCK: DurableObjectNamespace<RelayLock>;
  API_KEY: string;
  SETUP_CODE: string;
}

export type AuthInject =
  | { kind: "bearer" }
  | { kind: "api_key_header"; headerName: string; headerPrefix?: string }
  | { kind: "api_key_query"; queryParam: string }
  | { kind: "basic"; basicUsername?: string; basicPasswordMode?: "key_as_user" | "key_as_pass" };

interface RelayConfig {
  secret: string;
  allowedHosts: string[];
  authInject: AuthInject;
}

interface RelayState {
  paired: boolean;
  failedAttempts: number;
  config?: RelayConfig;
  pending?: RelayConfig & { expiresAt: number };
}

const MAX_ATTEMPTS = 5;
const PENDING_TTL_MS = 120_000;
const MAX_SKEW_SEC = 60;
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const IPV4_RE = /^\d+(?:\.\d+){3}$/;
const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
const QUERY_PARAM_RE = /^[A-Za-z0-9_.-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const STRIP_HEADERS = new Set([
  "host", "cookie", "authorization", "connection", "keep-alive", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "content-length", "forwarded",
  "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "true-client-ip",
]);
const FORBIDDEN_AUTH_HEADERS = new Set(["host", "cookie", "content-length", "transfer-encoding", "connection"]);
const FORWARD_RES_HEADERS = new Set([
  "content-type", "cache-control", "etag", "link", "retry-after", "x-request-id",
]);

const enc = new TextEncoder();
const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8" } });
const normCode = (s: string) => s.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
const toHex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

function safeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256(data: BufferSource): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

async function verifyHmac(secret: string, req: Request, method: string, target: string, body: Uint8Array): Promise<boolean> {
  const tsRaw = req.headers.get("x-umcp-timestamp") ?? "";
  const sig = req.headers.get("x-umcp-signature") ?? "";
  if (!/^\d{1,12}$/.test(tsRaw) || !HEX64_RE.test(sig)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(tsRaw)) > MAX_SKEW_SEC) return false;
  const bodyHex = toHex((await sha256(body)).buffer as ArrayBuffer);
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = toHex(await crypto.subtle.sign("HMAC", key, enc.encode(`${tsRaw}\n${method}\n${target}\n${bodyHex}`)));
  return safeEqual(enc.encode(expected), enc.encode(sig));
}

function validateHost(h: unknown): h is string {
  return typeof h === "string" && h.length <= 253 && HOST_RE.test(h) && !IPV4_RE.test(h) &&
    !h.endsWith(".local") && !h.endsWith(".internal");
}

function sanitizeAuthInject(v: unknown): AuthInject | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const a = v as Record<string, unknown>;
  if (a.kind === "bearer") return { kind: "bearer" };
  if (a.kind === "api_key_header") {
    if (typeof a.headerName !== "string" || a.headerName.length === 0 || a.headerName.length > 64) return null;
    const lower = a.headerName.toLowerCase();
    if (!HEADER_NAME_RE.test(a.headerName) || FORBIDDEN_AUTH_HEADERS.has(lower) || lower.startsWith("x-umcp-") || lower.startsWith("cf-")) return null;
    if (a.headerPrefix !== undefined && (typeof a.headerPrefix !== "string" || a.headerPrefix.length > 64 || /[\r\n]/.test(a.headerPrefix))) return null;
    return { kind: "api_key_header", headerName: a.headerName, ...(a.headerPrefix !== undefined ? { headerPrefix: a.headerPrefix } : {}) };
  }
  if (a.kind === "api_key_query") {
    if (typeof a.queryParam !== "string" || a.queryParam.length === 0 || a.queryParam.length > 64 || !QUERY_PARAM_RE.test(a.queryParam)) return null;
    return { kind: "api_key_query", queryParam: a.queryParam };
  }
  if (a.kind === "basic") {
    const mode = a.basicPasswordMode;
    if (mode !== undefined && mode !== "key_as_user" && mode !== "key_as_pass") return null;
    const user = a.basicUsername;
    if (user !== undefined && (typeof user !== "string" || user.length > 256 || /[\r\n]/.test(user))) return null;
    if (mode === "key_as_pass" && user?.includes(":")) return null;
    return { kind: "basic", ...(user !== undefined ? { basicUsername: user } : {}), ...(mode !== undefined ? { basicPasswordMode: mode } : {}) };
  }
  return null;
}

export class RelayLock extends DurableObject<Env> {
  private async loadState(): Promise<RelayState> {
    return (await this.ctx.storage.get<RelayState>("state")) ?? { paired: false, failedAttempts: 0 };
  }

  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (request.method === "GET" && (pathname === "/" || pathname === "/_umcp/health")) {
      const state = await this.loadState();
      return json({ ok: true, service: "umcp-cloudflare-relay", paired: state.paired });
    }
    if (request.method === "POST" && pathname === "/_umcp/pair") return this.handlePair(request);
    if (request.method === "POST" && pathname === "/_umcp/confirm") return this.handleConfirm(request);
    if (request.method === "POST" && pathname === "/_umcp/proxy") return this.handleProxy(request);
    return json({ error: "Not found" }, 404);
  }

  private async handlePair(request: Request): Promise<Response> {
    const apiKey = (this.env.API_KEY ?? "").trim();
    const expectedCode = normCode(this.env.SETUP_CODE ?? "");
    if (!apiKey || expectedCode.length < 6) {
      return json({ error: "Relay secrets API_KEY and SETUP_CODE are required" }, 503);
    }
    let parsed: unknown;
    try {
      parsed = await request.json();
    } catch {
      return json({ error: "Invalid JSON body" }, 400);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return json({ error: "Invalid JSON body" }, 400);
    }
    const body = parsed as Record<string, unknown>;

    return this.ctx.blockConcurrencyWhile(async () => {
      const state = await this.loadState();
      if (state.paired) return json({ error: "Already paired" }, 409);
      if (state.failedAttempts >= MAX_ATTEMPTS) return json({ error: "Locked after too many failed attempts" }, 423);

      const providedCode = typeof body.setupCode === "string" ? normCode(body.setupCode) : "";
      const match = safeEqual(await sha256(enc.encode(expectedCode)), await sha256(enc.encode(providedCode)));
      if (!match) {
        state.failedAttempts += 1;
        await this.ctx.storage.put("state", state);
        if (state.failedAttempts >= MAX_ATTEMPTS) return json({ error: "Locked after too many failed attempts" }, 423);
        return json({ error: "Invalid setup code", attemptsRemaining: MAX_ATTEMPTS - state.failedAttempts }, 401);
      }

      const { relaySecret, allowedHosts, authInject: rawInject } = body;
      if (typeof relaySecret !== "string" || relaySecret.length < 32 || relaySecret.length > 512) {
        return json({ error: "relaySecret must be 32-512 characters" }, 400);
      }
      if (!Array.isArray(allowedHosts) || allowedHosts.length === 0 || allowedHosts.length > 50 || !allowedHosts.every(validateHost)) {
        return json({ error: "allowedHosts must be a non-empty list of exact lowercase hostnames" }, 400);
      }
      const authInject = sanitizeAuthInject(rawInject);
      if (!authInject) return json({ error: "Invalid authInject configuration" }, 400);

      state.failedAttempts = 0;
      state.pending = { secret: relaySecret, allowedHosts: [...new Set(allowedHosts)], authInject, expiresAt: Date.now() + PENDING_TTL_MS };
      await this.ctx.storage.put("state", state);
      return json({ ok: true, state: "pending" });
    });
  }

  private async handleConfirm(request: Request): Promise<Response> {
    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    return this.ctx.blockConcurrencyWhile(async () => {
      const state = await this.loadState();
      if (state.paired) return json({ error: "Already paired" }, 409);
      if (!state.pending || Date.now() > state.pending.expiresAt) return json({ error: "No active pending pairing" }, 401);
      if (!(await verifyHmac(state.pending.secret, request, "POST", "/_umcp/confirm", bodyBytes))) {
        return json({ error: "Invalid or expired signature" }, 401);
      }
      const { secret, allowedHosts, authInject } = state.pending;
      await this.ctx.storage.put<RelayState>("state", { paired: true, failedAttempts: 0, config: { secret, allowedHosts, authInject } });
      return json({ ok: true, state: "paired" });
    });
  }

  private async handleProxy(request: Request): Promise<Response> {
    const apiKey = (this.env.API_KEY ?? "").trim();
    if (!apiKey) return json({ error: "Relay secret API_KEY is required" }, 503);
    const state = await this.loadState();
    const cfg = state.paired
      ? state.config
      : state.pending && Date.now() <= state.pending.expiresAt ? state.pending : undefined;
    if (!cfg) return json({ error: "Relay not paired" }, 401);

    const targetUrl = request.headers.get("x-umcp-target-url") ?? "";
    const method = (request.headers.get("x-umcp-method") ?? "").toUpperCase();
    if (!ALLOWED_METHODS.has(method)) return json({ error: "Unsupported method" }, 400);

    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    if (!(await verifyHmac(cfg.secret, request, method, targetUrl, bodyBytes))) {
      return json({ error: "Invalid or expired signature" }, 401);
    }

    if (targetUrl !== targetUrl.trim() || !targetUrl.toLowerCase().startsWith("https://")) {
      return json({ error: "Target URL blocked by host allowlist" }, 403);
    }
    let url: URL;
    try {
      url = new URL(targetUrl);
    } catch {
      return json({ error: "Invalid target URL" }, 403);
    }
    const authority = targetUrl.slice(8).split(/[/?#\\]/, 1)[0];
    if (url.protocol !== "https:" || url.port !== "" || url.username !== "" || url.password !== "" ||
        authority.includes("@") || !cfg.allowedHosts.includes(url.hostname.toLowerCase())) {
      return json({ error: "Target URL blocked by host allowlist" }, 403);
    }

    const headers = new Headers();
    const injectHeaderLower = cfg.authInject.kind === "api_key_header" ? cfg.authInject.headerName.toLowerCase() : "";
    for (const [k, v] of request.headers.entries()) {
      const lower = k.toLowerCase();
      if (STRIP_HEADERS.has(lower) || lower.startsWith("x-umcp-") || lower.startsWith("cf-") || lower === injectHeaderLower) continue;
      headers.set(k, v);
    }

    if (cfg.authInject.kind === "bearer") {
      headers.set("Authorization", `Bearer ${apiKey}`);
    } else if (cfg.authInject.kind === "api_key_header") {
      headers.set(cfg.authInject.headerName, `${cfg.authInject.headerPrefix ?? ""}${apiKey}`);
    } else if (cfg.authInject.kind === "api_key_query") {
      url.searchParams.set(cfg.authInject.queryParam, apiKey);
    } else {
      const raw = cfg.authInject.basicPasswordMode === "key_as_pass"
        ? `${cfg.authInject.basicUsername ?? ""}:${apiKey}`
        : `${apiKey}:${cfg.authInject.basicUsername ?? ""}`;
      headers.set("Authorization", `Basic ${btoa(raw)}`);
    }

    let upstream: Response;
    try {
      upstream = await fetch(url.toString(), {
        method,
        headers,
        body: method === "GET" || method === "HEAD" || bodyBytes.byteLength === 0 ? undefined : bodyBytes,
        redirect: "manual",
      });
    } catch {
      return json({ error: "Upstream request failed" }, 502);
    }

    if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      return json({ error: "Upstream redirect blocked" }, 502);
    }

    const resHeaders = new Headers();
    for (const [k, v] of upstream.headers.entries()) {
      const lower = k.toLowerCase();
      if (FORWARD_RES_HEADERS.has(lower) || lower.startsWith("x-ratelimit-") || lower.startsWith("ratelimit-")) {
        resHeaders.set(k, v);
      }
    }
    const resBody = method === "HEAD" || upstream.status === 204 || upstream.status === 205 ? null : upstream.body;
    return new Response(resBody, { status: upstream.status, headers: resHeaders });
  }
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return env.RELAY_LOCK.get(env.RELAY_LOCK.idFromName("singleton")).fetch(request);
  },
};
