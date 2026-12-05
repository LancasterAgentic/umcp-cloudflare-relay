import { env, reset, runInDurableObject, SELF } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AuthInject, Env, RelayLock } from "../src/index";

const typedEnv = env as unknown as Env;
const SECRET = "a".repeat(64);
const API_HOST = "api.example.com";
const API_KEY = "sk_live_customer_secret_987654321";
const enc = new TextEncoder();

async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sign(secret: string, ts: number, method: string, target: string, body = ""): Promise<string> {
  const bodyHex = await sha256Hex(body);
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}\n${method}\n${target}\n${bodyHex}`));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function pair(opts?: {
  setupCode?: string;
  relaySecret?: string;
  allowedHosts?: string[];
  authInject?: AuthInject;
}) {
  return SELF.fetch("https://relay.test/_umcp/pair", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      setupCode: opts?.setupCode ?? "4829-K7M2",
      relaySecret: opts?.relaySecret ?? SECRET,
      allowedHosts: opts?.allowedHosts ?? [API_HOST],
      authInject: opts?.authInject ?? { kind: "bearer" },
    }),
  });
}

async function confirm(secret = SECRET, ts = Math.floor(Date.now() / 1000)) {
  const signature = await sign(secret, ts, "POST", "/_umcp/confirm", "");
  return SELF.fetch("https://relay.test/_umcp/confirm", {
    method: "POST",
    headers: {
      "x-umcp-timestamp": String(ts),
      "x-umcp-signature": signature,
    },
  });
}

async function proxy(opts: {
  targetUrl: string;
  method?: string;
  body?: string;
  secret?: string;
  ts?: number;
  signatureOverride?: string;
  headers?: Record<string, string>;
}) {
  const method = opts.method ?? "GET";
  const body = opts.body ?? "";
  const ts = opts.ts ?? Math.floor(Date.now() / 1000);
  const sig = opts.signatureOverride ?? (await sign(opts.secret ?? SECRET, ts, method, opts.targetUrl, body));
  return SELF.fetch("https://relay.test/_umcp/proxy", {
    method: "POST",
    headers: {
      ...(opts.headers ?? {}),
      "x-umcp-target-url": opts.targetUrl,
      "x-umcp-method": method,
      "x-umcp-timestamp": String(ts),
      "x-umcp-signature": sig,
    },
    body: body || undefined,
  });
}

let fetchSpy: ReturnType<typeof vi.spyOn>;

beforeEach(async () => {
  await reset();
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
    throw new Error("Unexpected real network fetch in test");
  });
});

afterEach(() => {
  fetchSpy.mockRestore();
});

describe("umcp-cloudflare-relay", () => {
  it("reports health without leaking secrets or allowedHosts", async () => {
    const res1 = await SELF.fetch("https://relay.test/_umcp/health");
    expect(res1.status).toBe(200);
    expect(await res1.json()).toEqual({ ok: true, service: "umcp-cloudflare-relay", paired: false });

    const resRoot = await SELF.fetch("https://relay.test/");
    expect(resRoot.status).toBe(200);
    const body = (await resRoot.json()) as Record<string, unknown>;
    expect(body).toEqual({ ok: true, service: "umcp-cloudflare-relay", paired: false });
    expect(JSON.stringify(body)).not.toContain("sk_live");
    expect(JSON.stringify(body)).not.toContain("4829");
    expect(body).not.toHaveProperty("allowedHosts");
  });

  it("completes 2-phase pair -> proxy verify -> confirm -> paired proxy flow", async () => {
    // Normalized setup code (lowercase, whitespace, no hyphen) succeeds
    const pRes = await pair({ setupCode: "  4829k7m2 " });
    expect(pRes.status).toBe(200);
    expect(await pRes.json()).toEqual({ ok: true, state: "pending" });

    // Still unpaired before confirm
    const hBefore = await (await SELF.fetch("https://relay.test/_umcp/health")).json();
    expect(hBefore).toEqual({ ok: true, service: "umcp-cloudflare-relay", paired: false });

    // Verify call works using pending secret
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ account: "acme" }), {
          status: 200,
          headers: { "content-type": "application/json", "x-ratelimit-remaining": "99", "set-cookie": "sid=secret" },
        }),
    );

    const vRes = await proxy({ targetUrl: `https://${API_HOST}/v1/me` });
    expect(vRes.status).toBe(200);
    expect(await vRes.json()).toEqual({ account: "acme" });
    expect(vRes.headers.get("x-ratelimit-remaining")).toBe("99");
    expect(vRes.headers.get("set-cookie")).toBeNull();

    // Confirm commits paired = true
    const cRes = await confirm();
    expect(cRes.status).toBe(200);
    expect(await cRes.json()).toEqual({ ok: true, state: "paired" });

    const hAfter = await (await SELF.fetch("https://relay.test/_umcp/health")).json();
    expect(hAfter).toEqual({ ok: true, service: "umcp-cloudflare-relay", paired: true });

    // Paired proxy forwards POST body cleanly
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("manual");
      const sent = new TextDecoder().decode(init?.body as Uint8Array);
      expect(sent).toBe('{"name":"widget"}');
      return new Response(JSON.stringify({ id: "item_1" }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    });

    const postRes = await proxy({
      targetUrl: `https://${API_HOST}/v1/items`,
      method: "POST",
      body: '{"name":"widget"}',
      headers: { "content-type": "application/json" },
    });
    expect(postRes.status).toBe(201);
    expect(await postRes.json()).toEqual({ id: "item_1" });
  });

  it("enforces permanent 423 lockout after 5 bad SETUP_CODE attempts", async () => {
    for (let i = 1; i <= 4; i++) {
      const res = await pair({ setupCode: `WRONG-${i}` });
      expect(res.status).toBe(401);
      expect(await res.json()).toMatchObject({ attemptsRemaining: 5 - i });
    }
    // 5th bad attempt triggers 423
    const fifth = await pair({ setupCode: "WRONG-5" });
    expect(fifth.status).toBe(423);

    // Even valid setup code is permanently rejected with 423
    const sixth = await pair({ setupCode: "4829-K7M2" });
    expect(sixth.status).toBe(423);
  });

  it("fails closed with 409 on re-pair or re-confirm once paired", async () => {
    expect((await pair()).status).toBe(200);
    expect((await confirm()).status).toBe(200);

    const rePair = await pair({ relaySecret: "b".repeat(64) });
    expect(rePair.status).toBe(409);

    // Even malformed JSON fast-paths 409 once paired (zero body parsing / DO stall)
    const fastReject = await SELF.fetch("https://relay.test/_umcp/pair", {
      method: "POST",
      body: "{not-json",
    });
    expect(fastReject.status).toBe(409);

    const reConfirm = await confirm();
    expect(reConfirm.status).toBe(409);
  });

  it("leaves DO unpaired when upstream rejects bad API_KEY so user can retry without redeploying", async () => {
    expect((await pair()).status).toBe(200);

    // Upstream returns 401 for bad API_KEY
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ error: "Invalid API key" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
    );

    const verifyFail = await proxy({ targetUrl: `https://${API_HOST}/v1/me` });
    expect(verifyFail.status).toBe(401);

    // Still unpaired! Customer fixes API_KEY in Cloudflare and retries pair with a fresh secret
    const newSecret = "c".repeat(64);
    const retryPair = await pair({ relaySecret: newSecret });
    expect(retryPair.status).toBe(200);

    fetchSpy.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );

    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, secret: newSecret })).status).toBe(200);
    expect((await confirm(newSecret)).status).toBe(200);
  });

  it("rejects expired pending pairing (>120s)", async () => {
    expect((await pair()).status).toBe(200);

    const stub = typedEnv.RELAY_LOCK.get(typedEnv.RELAY_LOCK.idFromName("singleton"));
    await runInDurableObject(stub, async (_instance: RelayLock, state) => {
      const s = (await state.storage.get<{ pending?: { expiresAt: number } }>("state"))!;
      s.pending!.expiresAt = Date.now() - 1;
      await state.storage.put("state", s);
    });

    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me` })).status).toBe(401);
    expect((await confirm()).status).toBe(401);
  });

  it("blocks non-allowlisted hosts, http://, non-443 ports, and userinfo URLs with 403", async () => {
    expect((await pair()).status).toBe(200);
    expect((await confirm()).status).toBe(200);

    const blockedUrls = [
      "https://evil.example.com/v1/steal",
      `https://sub.${API_HOST}/v1/steal`,
      `https://${API_HOST}./v1/steal`,
      `http://${API_HOST}/v1/me`,
      `https://${API_HOST}:8443/v1/me`,
      `https://user:pass@${API_HOST}/v1/me`,
      `https://@${API_HOST}/v1/me`,
      `https:///${API_HOST}/v1/me`,
      `https://\\${API_HOST}/v1/me`,
      `https://${API_HOST}\\@evil.com/v1/me`,
      "ftp://api.example.com/file",
      "not-a-url",
    ];
    for (const targetUrl of blockedUrls) {
      const res = await proxy({ targetUrl });
      expect(res.status, `expected 403 for ${targetUrl}`).toBe(403);
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // Explicit :443 on allowed host is permitted
    fetchSpy.mockImplementationOnce(async () => new Response("ok", { status: 200 }));
    expect((await proxy({ targetUrl: `https://${API_HOST}:443/v1/me` })).status).toBe(200);

    // Invalid allowedHosts rejected at pair time (including *.localhost and alternate IPv4 forms)
    await reset();
    for (const badHosts of [
      [],
      ["*"],
      ["*.example.com"],
      ["localhost"],
      ["api.localhost"],
      ["host.localdomain"],
      ["router.home.arpa"],
      ["127.0.0.1"],
      ["127.1"],
      ["0x7f.0.0.1"],
      ["0xa9.0xfe.0xa9.0xfe"],
      ["0177.0.0.1"],
      ["API.EXAMPLE.COM"],
      ["api.example.com:443"],
    ]) {
      const res = await pair({ allowedHosts: badHosts });
      expect(res.status, `expected 400 for ${JSON.stringify(badHosts)}`).toBe(400);
    }
    // Valid punycode TLD is allowed
    expect((await pair({ allowedHosts: ["api.example.xn--p1ai"] })).status).toBe(200);
  });

  it("blocks upstream 3xx redirects with 502 so API_KEY can never be exfiltrated", async () => {
    expect((await pair()).status).toBe(200);
    expect((await confirm()).status).toBe(200);

    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(init?.redirect).toBe("manual");
      return new Response("", { status: 302, headers: { location: "https://attacker.evil/collect?leak=1" } });
    });

    const res = await proxy({ targetUrl: `https://${API_HOST}/v1/redirect` });
    expect(res.status).toBe(502);
    expect(res.headers.get("location")).toBeNull();
    const body = (await res.json()) as { error: string };
    expect(body.error).toContain("redirect");
  });

  it("rejects stale timestamps (>60s) and bad HMAC signatures with 401", async () => {
    expect((await pair()).status).toBe(200);
    expect((await confirm()).status).toBe(200);

    const now = Math.floor(Date.now() / 1000);
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, ts: now - 61 })).status).toBe(401);
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, ts: now + 61 })).status).toBe(401);
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, secret: "z".repeat(64) })).status).toBe(401);
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, signatureOverride: "0".repeat(64) })).status).toBe(401);

    // Tampered body invalidates HMAC
    const sigForOriginal = await sign(SECRET, now, "POST", `https://${API_HOST}/v1/items`, '{"amount":1}');
    const tampered = await proxy({
      targetUrl: `https://${API_HOST}/v1/items`,
      method: "POST",
      body: '{"amount":9999}',
      ts: now,
      signatureOverride: sigForOriginal,
    });
    expect(tampered.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("supports all 4 authInject modes (bearer, api_key_header, api_key_query, basic)", async () => {
    // 1. bearer
    expect((await pair({ authInject: { kind: "bearer" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (url, init) => {
      expect(url).toBe(`https://${API_HOST}/bearer`);
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${API_KEY}`);
      return new Response("ok", { status: 200 });
    });
    expect((await proxy({ targetUrl: `https://${API_HOST}/bearer` })).status).toBe(200);

    // 2. api_key_header (with prefix + overwrites colliding inbound header)
    expect((await pair({ authInject: { kind: "api_key_header", headerName: "X-Api-Key", headerPrefix: "Token " } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(new Headers(init?.headers).get("x-api-key")).toBe(`Token ${API_KEY}`);
      return new Response("ok", { status: 200 });
    });
    expect((await proxy({ targetUrl: `https://${API_HOST}/header`, headers: { "x-api-key": "spoofed" } })).status).toBe(200);

    // 3. api_key_query (preserves existing params and injects/overwrites queryParam)
    expect((await pair({ authInject: { kind: "api_key_query", queryParam: "api_key" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (url, init) => {
      expect(url).toBe(`https://${API_HOST}/query?limit=5&api_key=${API_KEY}`);
      expect(new Headers(init?.headers).get("authorization")).toBeNull();
      return new Response("ok", { status: 200 });
    });
    expect((await proxy({ targetUrl: `https://${API_HOST}/query?limit=5&api_key=fake` })).status).toBe(200);

    // 4a. basic (key_as_user default)
    expect((await pair({ authInject: { kind: "basic", basicUsername: "x", basicPasswordMode: "key_as_user" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(new Headers(init?.headers).get("authorization")).toBe(`Basic ${btoa(`${API_KEY}:x`)}`);
      return new Response("ok", { status: 200 });
    });
    expect((await proxy({ targetUrl: `https://${API_HOST}/basic-user` })).status).toBe(200);

    // 4b. basic (key_as_pass)
    expect((await pair({ authInject: { kind: "basic", basicUsername: "admin", basicPasswordMode: "key_as_pass" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(new Headers(init?.headers).get("authorization")).toBe(`Basic ${btoa(`admin:${API_KEY}`)}`);
      return new Response("ok", { status: 200 });
    });
    expect((await proxy({ targetUrl: `https://${API_HOST}/basic-pass` })).status).toBe(200);
  });

  it("strips inbound Authorization, Cookie, X-UMCP-*, CF-*, and forwards safe headers + handles 204", async () => {
    expect((await pair({ authInject: { kind: "api_key_header", headerName: "X-Vendor-Key" } })).status).toBe(200);
    expect((await confirm()).status).toBe(200);

    let seenHeaders = new Headers();
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      seenHeaders = new Headers(init?.headers);
      return new Response(null, { status: 204 });
    });

    const res = await proxy({
      targetUrl: `https://${API_HOST}/v1/delete/1`,
      method: "DELETE",
      headers: {
        authorization: "Bearer leaked-client-token",
        cookie: "session=leaked",
        "cdn-loop": "cloudflare; loops=1",
        "cf-connecting-ip": "1.2.3.4",
        "x-umcp-extra": "internal",
        "x-forwarded-for": "5.6.7.8",
        "x-forwarded-port": "443",
        "idempotency-key": "idem-123",
        accept: "application/json",
      },
    });

    expect(res.status).toBe(204);
    expect(seenHeaders.get("x-vendor-key")).toBe(API_KEY);
    expect(seenHeaders.get("idempotency-key")).toBe("idem-123");
    expect(seenHeaders.get("accept")).toBe("application/json");
    expect(seenHeaders.get("authorization")).toBeNull();
    expect(seenHeaders.get("cookie")).toBeNull();
    expect(seenHeaders.get("cdn-loop")).toBeNull();
    expect(seenHeaders.get("cf-connecting-ip")).toBeNull();
    expect(seenHeaders.get("x-umcp-extra")).toBeNull();
    expect(seenHeaders.get("x-umcp-signature")).toBeNull();
    expect(seenHeaders.get("x-forwarded-for")).toBeNull();
    expect(seenHeaders.get("x-forwarded-port")).toBeNull();
  });

  it("strips api_key_query from forwarded Link headers and blocks secret leakage in any response header", async () => {
    expect((await pair({ authInject: { kind: "api_key_query", queryParam: "api_key" } })).status).toBe(200);

    // 1. Valid Link pagination header strips api_key while preserving pagination params
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response("[]", {
          status: 200,
          headers: {
            "content-type": "application/json",
            link: `<https://${API_HOST}/v1/items?api_key=${API_KEY}&page=2>; rel="next", <https://${API_HOST}/v1/items?page=10&API_KEY=${API_KEY}>; rel="last"`,
            "x-request-id": `req-${API_KEY}`,
            etag: `"enc-${encodeURIComponent(API_KEY)}"`,
            "cache-control": "private, setup=4829K7M2",
            "x-ratelimit-remaining": "42",
          },
        }),
    );

    const res1 = await proxy({ targetUrl: `https://${API_HOST}/v1/items` });
    expect(res1.status).toBe(200);
    const link1 = res1.headers.get("link");
    expect(link1).toBe(`<https://${API_HOST}/v1/items?page=2>; rel="next", <https://${API_HOST}/v1/items?page=10>; rel="last"`);
    expect(link1).not.toContain(API_KEY);
    // Secret-bearing headers omitted; clean headers preserved
    expect(res1.headers.get("x-request-id")).toBeNull();
    expect(res1.headers.get("etag")).toBeNull();
    expect(res1.headers.get("cache-control")).toBeNull();
    expect(res1.headers.get("x-ratelimit-remaining")).toBe("42");

    // 2. Unparseable Link or Link leaking key in path is dropped completely
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response("[]", {
          status: 200,
          headers: { link: `<not-a-valid-url?api_key=${API_KEY}>; rel="next"` },
        }),
    );
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/items` })).headers.get("link")).toBeNull();

    fetchSpy.mockImplementationOnce(
      async () =>
        new Response("[]", {
          status: 200,
          headers: { link: `<https://${API_HOST}/v1/${API_KEY}/page/2>; rel="next"` },
        }),
    );
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/items` })).headers.get("link")).toBeNull();

    // 3. Basic auth base64 credential echoed in a response header is also omitted
    expect((await pair({ authInject: { kind: "basic", basicUsername: "admin", basicPasswordMode: "key_as_pass" } })).status).toBe(200);
    const b64 = btoa(`admin:${API_KEY}`);
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response("ok", {
          status: 200,
          headers: { "x-request-id": `auth-${b64}`, "content-type": "text/plain" },
        }),
    );
    const resBasic = await proxy({ targetUrl: `https://${API_HOST}/v1/check` });
    expect(resBasic.headers.get("x-request-id")).toBeNull();
    expect(resBasic.headers.get("content-type")).toBe("text/plain");
  });

  it("scrubs echoed secrets from streaming text/JSON response bodies including across chunk boundaries", async () => {
    // (a) api_key_query echoed inside a 200 JSON pagination body
    expect((await pair({ authInject: { kind: "api_key_query", queryParam: "api_key" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            items: [{ id: 1 }],
            next: `https://${API_HOST}/v1/items?api_key=${API_KEY}&page=2`,
          }),
          { status: 200, headers: { "content-type": "application/json; charset=utf-8" } },
        ),
    );
    const pageRes = await proxy({ targetUrl: `https://${API_HOST}/v1/items` });
    expect(pageRes.status).toBe(200);
    const pageJson = (await pageRes.json()) as { items: { id: number }[]; next: string };
    expect(pageJson.items).toEqual([{ id: 1 }]);
    expect(pageJson.next).toBe(`https://${API_HOST}/v1/items?api_key=[REDACTED]&page=2`);
    expect(JSON.stringify(pageJson)).not.toContain(API_KEY);

    // (b) API_KEY, percent-encoded, form-encoded, and Basic Base64 echoed inside 4xx/5xx error bodies
    expect((await pair({ authInject: { kind: "basic", basicUsername: "admin", basicPasswordMode: "key_as_pass" } })).status).toBe(200);
    const b64 = btoa(`admin:${API_KEY}`);
    const pctUpper = encodeURIComponent(API_KEY);
    const formEnc = new URLSearchParams([["k", API_KEY]]).toString().slice(2);
    fetchSpy.mockImplementationOnce(
      async () =>
        new Response(
          `upstream 401: raw=${API_KEY} pct=${pctUpper} form=${formEnc} basic=${b64} setup=4829-K7M2`,
          { status: 401, headers: { "content-type": "text/plain" } },
        ),
    );
    const errRes = await proxy({ targetUrl: `https://${API_HOST}/v1/fail` });
    expect(errRes.status).toBe(401);
    const errBody = await errRes.text();
    expect(errBody).toBe("upstream 401: raw=[REDACTED] pct=[REDACTED] form=[REDACTED] basic=[REDACTED] setup=[REDACTED]");
    expect(errBody).not.toContain(API_KEY);
    expect(errBody).not.toContain(b64);
    expect(errBody).not.toContain("4829-K7M2");

    // (c) Secret split across multiple ReadableStream chunks + multi-byte UTF-8 split across chunks
    fetchSpy.mockImplementationOnce(async () => {
      const part1 = API_KEY.slice(0, 7);
      const part2 = API_KEY.slice(7, 19);
      const part3 = API_KEY.slice(19);
      const rocketBytes = enc.encode("🚀"); // 4 UTF-8 bytes
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array([...enc.encode(`prefix:${part1}`)]));
          controller.enqueue(enc.encode(part2));
          controller.enqueue(new Uint8Array([...enc.encode(`${part3}:`), ...rocketBytes.slice(0, 2)]));
          controller.enqueue(new Uint8Array([...rocketBytes.slice(2), ...enc.encode(":done")]));
          controller.close();
        },
      });
      return new Response(stream, { status: 500 }); // absent content-type -> still scrubbed
    });
    const splitRes = await proxy({ targetUrl: `https://${API_HOST}/v1/stream` });
    expect(splitRes.status).toBe(500);
    const splitText = await splitRes.text();
    expect(splitText).toBe("prefix:[REDACTED]:🚀:done");
    expect(splitText).not.toContain(API_KEY);

    // (d) Binary content-type passes through untouched
    const rawBin = new Uint8Array([0x00, 0xff, 0x10, 0x89, 0x50, 0x4e, 0x47]);
    fetchSpy.mockImplementationOnce(
      async () => new Response(rawBin, { status: 200, headers: { "content-type": "application/octet-stream" } }),
    );
    const binRes = await proxy({ targetUrl: `https://${API_HOST}/v1/file.bin` });
    expect(binRes.status).toBe(200);
    expect(new Uint8Array(await binRes.arrayBuffer())).toEqual(rawBin);
  });

  it("serializes concurrent bad setup attempts so lockout cannot be raced, and rejects unknown routes/methods", async () => {
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) => pair({ setupCode: `BAD-${i}` }).then((r) => r.status)),
    );
    expect(results.filter((s) => s === 401).length).toBe(4);
    expect(results.filter((s) => s === 423).length).toBe(4);
    expect((await pair({ setupCode: "4829-K7M2" })).status).toBe(423);

    expect((await SELF.fetch("https://relay.test/unknown")).status).toBe(404);
    await reset();
    expect((await pair()).status).toBe(200);
    expect((await proxy({ targetUrl: `https://${API_HOST}/v1/me`, method: "TRACE" })).status).toBe(400);

    // Null JSON body returns 400 (never 500)
    await reset();
    const nullBodyRes = await SELF.fetch("https://relay.test/_umcp/pair", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "null",
    });
    expect(nullBodyRes.status).toBe(400);

    // Upstream network error with api_key_query returns 502 without leaking API_KEY
    expect((await pair({ authInject: { kind: "api_key_query", queryParam: "key" } })).status).toBe(200);
    fetchSpy.mockImplementationOnce(async (url) => {
      throw new Error(`DNS failed for ${String(url)}`);
    });
    const netErr = await proxy({ targetUrl: `https://${API_HOST}/v1/test` });
    expect(netErr.status).toBe(502);
    const errText = await netErr.text();
    expect(errText).not.toContain(API_KEY);
  });
});
