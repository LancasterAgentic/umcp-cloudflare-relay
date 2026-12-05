# Universal MCP — Zero-Custody Cloudflare Relay

[![Connect with Universal MCP](https://universalmcp.app/badge/universal-mcp.svg)](https://universalmcp.app/connect/universal-mcp)
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LancasterAgentic/umcp-cloudflare-relay)

Keep your software API keys **100% inside your own Cloudflare account** while connecting any API to [Universal MCP](https://universalmcp.app). Universal MCP never receives, stores, or logs your API key — it signs requests with a paired HMAC secret and your Worker injects `API_KEY` locally before calling your software's API.

Works on the **Cloudflare Workers Free plan** using a single SQLite-backed Durable Object (`RelayLock`) with zero external databases or manual resource IDs.

- **MCP Documentation & Client Setup Guides:** [https://universalmcp.app/docs/mcp](https://universalmcp.app/docs/mcp)

## How It Works

```text
Your AI (ChatGPT / Claude / Gemini / Cursor)
   │
   ▼
Universal MCP  ──(HMAC-SHA256 signed, zero API key)──▶  Your Cloudflare Worker (this repo)
                                                           │  1. Verifies HMAC + ±60s timestamp
                                                           │  2. Enforces HTTPS:443 + pinned allowedHosts
                                                           │  3. Strips inbound auth/cookie/proxy headers
                                                           │  4. Injects env.API_KEY locally
                                                           │  5. Blocks 3xx redirects (no key leak)
                                                           ▼
                                                        Your Software API
```

## Security Guarantees

Full Universal MCP security architecture & privacy policy: **[https://universalmcp.app/security](https://universalmcp.app/security)** · **[https://universalmcp.app/privacy](https://universalmcp.app/privacy)**.

All logic lives in one auditable TypeScript file ([`src/index.ts`](src/index.ts)):

- **Zero API-key custody:** `API_KEY` is stored as an encrypted Cloudflare Worker secret in *your* account and is never returned or echoed by any endpoint.
- **2-phase atomic pairing:**
  1. `POST /_umcp/pair` verifies your one-time `SETUP_CODE` (constant-time SHA-256 compare) and creates a 2-minute pending pairing while leaving `paired = false`.
  2. Universal MCP runs a live verification call through `POST /_umcp/proxy`. If your `API_KEY` was mistyped, the relay stays unpaired so you can update `API_KEY` in Cloudflare Settings and retry without redeploying.
  3. `POST /_umcp/confirm` atomically commits `paired = true`, permanently locking the relay (`409` on any future pair attempt).
- **Brute-force lockout:** 5 failed `SETUP_CODE` attempts permanently lock pairing (`423 Locked`) in durable SQLite storage until you redeploy.
- **No open proxy:** Only `https://` URLs on default port `443`, with zero userinfo (`user:pass@`), whose hostname exactly matches the pinned `allowedHosts` list are forwarded (`403` otherwise).
- **Redirect exfiltration blocked:** Upstream `fetch` runs with `redirect: "manual"` and rejects any `3xx` response with `502` so an upstream redirect can never carry your `API_KEY` to another host.
- **Strict request signing & header hygiene:** Every proxy and confirm call requires `X-UMCP-Timestamp` (±60s skew) and `X-UMCP-Signature` (`HMAC-SHA256` over `${ts}\n${method}\n${target}\n${sha256(body)}`). Inbound `Authorization`, `Cookie`, `Host`, `CF-*`, `X-UMCP-*`, forwarding headers, and any colliding auth header are stripped before forwarding.

## Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /` or `GET /_umcp/health` | Returns `{ ok: true, service: "umcp-cloudflare-relay", paired }` (never leaks secrets or `allowedHosts`). |
| `POST /_umcp/pair` | Verifies `SETUP_CODE` and stages `{ relaySecret, allowedHosts, authInject }` for 120s. |
| `POST /_umcp/proxy` | Verifies HMAC signature + host allowlist, injects `API_KEY` (`bearer`, `api_key_header`, `api_key_query`, or `basic`), forwards request, blocks `3xx` redirects. |
| `POST /_umcp/confirm` | Verifies HMAC signature with pending secret and permanently locks `paired = true`. |

## Local Development & Testing

```bash
npm install
npm test
npm run typecheck
```

To run locally with Wrangler:

```bash
cp .dev.vars.example .dev.vars
# Fill in API_KEY and SETUP_CODE in .dev.vars
npm run dev
```

## License

MIT License — Copyright (c) 2026 **Lancaster Agentic LLC**. See [`LICENSE`](LICENSE).
