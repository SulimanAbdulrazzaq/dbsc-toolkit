<p align="center">
  <img src="./assets/banner.png" width="880" alt="DBSC Toolkit">
</p>

<h1 align="center">DBSC Toolkit</h1>

<p align="center">
  <strong>Stop stolen session cookies from being replayed on another device.</strong><br>
  Device Bound Session Credentials for Node.js — one framework-agnostic core with adapters for Express, Fastify, Hono, Next.js, NestJS, Koa, SvelteKit, Electron and raw <code>node:http</code>, plus a Web Crypto polyfill so every browser is covered, not just Chrome. A language-neutral protocol spec with a Node reference implementation.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/dbsc-toolkit"><img src="https://img.shields.io/npm/v/dbsc-toolkit.svg" alt="npm"></a>
  <a href="https://www.npmjs.com/package/dbsc-toolkit"><img src="https://img.shields.io/npm/dm/dbsc-toolkit.svg" alt="downloads"></a>
  <a href="https://github.com/SulimanAbdulrazzaq/dbsc-toolkit/actions/workflows/ci.yml"><img src="https://github.com/SulimanAbdulrazzaq/dbsc-toolkit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/types-TypeScript-blue.svg" alt="TypeScript">
  <a href="./LICENSE"><img src="https://img.shields.io/npm/l/dbsc-toolkit.svg" alt="License"></a>
  <a href="https://nodejs.org"><img src="https://img.shields.io/node/v/dbsc-toolkit.svg" alt="Node"></a>
</p>

<p align="center">
  <a href="https://sulimanabdulrazzaq.github.io/dbsc-toolkit/">Docs site</a> ·
  <a href="https://dbsc-toolkit.onrender.com/">Live demo</a> ·
  <a href="./docs/quickstart.md">Quickstart</a> ·
  <a href="./SECURITY.md">Security policy</a>
</p>

## The problem

An attacker steals a session cookie — XSS, infostealer malware, a leaked log, a compromised proxy. The moment they have it, they paste it into their own browser and they're you. `HttpOnly` didn't matter. `Secure` didn't matter. Rotating the token only shortens the window; it doesn't close it.

## The solution

DBSC binds the session to a cryptographic key generated on the user's device at login. The cookie is still stealable — but every refresh, and every guarded request, needs a signature from that key. An attacker on another machine has nothing to sign with. The replay 403s.

```
   Browser                                   Server
   ───────                                   ──────
   sign in  ─────────────────────────────▶   issue session + Secure-Session-Registration
   generate keypair (TPM / IndexedDB)
   register public key  ──────────────────▶   store key, bind to session
                          ◀──────────────────  bound session cookie
   ...later, on a guarded request:
   sign challenge with private key  ──────▶   verify signature → 200
   stolen cookie, no key            ──────▶   403  ✋
```

<p align="center">
  <img src="./assets/demo.gif" width="720" alt="Login → bound → stolen-cookie replay → 403">
</p>

### What a stolen cookie gets the attacker

<p align="center">
  <img src="./assets/what-stealer-sees.png" width="760" alt="Attacker replays the stolen cookie from another machine and the request is rejected">
</p>

The cookie copies fine. The key doesn't — it never left the user's device. So the replayed request fails the proof check.

## Live demo

**<https://dbsc-toolkit.onrender.com/>** — sign in, then hit the **"simulate stolen cookie"** button. It fires a bare request with the bound cookie and no proof, and comes back `403 MISSING_PROOF`. That's the whole library in one button.

Chromium 145+ lands on `tier: "dbsc"` (TPM-backed); Firefox/Safari land on `tier: "bound"` (Web Crypto polyfill). Same guard either way.

## Why DBSC Toolkit exists

Native DBSC currently ships only on Chromium-based browsers. That leaves Firefox, Safari, mobile, and older Chromium users on plain cookies — defeating the point if you're trying to stop cookie theft across your whole user base.

DBSC Toolkit extends device-bound sessions to those browsers through a Web Crypto polyfill, so every user gets the same per-request guard. Today it's one of the few open-source implementations providing cross-browser DBSC-style protection for Node.js.

It's built in two layers. The protocol — every header, JWS shape, and the storage and cookie contracts — is written up as a **language-neutral spec** in [`spec/`](./spec/), with real test vectors. This Node.js package is the **reference implementation** of that spec. The spec is designed so a conforming server can be built in any ecosystem, and the [test vectors](./spec/vectors) are what each one targets.

**PHP implementation:** [report-uri/dbsc-php](https://github.com/report-uri/dbsc-php) — an independent native-only DBSC server by Scott Helme (Report URI). It was built separately and cross-validates against these same vectors, so the two implementations verify each other's ES256 proofs.

## Install

```sh
npm install dbsc-toolkit
```

Framework and storage drivers are optional peer deps — install only what you use:

```sh
npm install express ioredis              # Express + Redis
npm install fastify @fastify/cookie pg   # Fastify + Postgres
```

## Integration

Four calls on the server, one tag in the page. No rewrite of your login or session store:

```ts
const dbsc = createDbsc({ storage, expectSessionId: (req) => req.sessionID }); // 1. configure once
dbsc.install(app);                                   // 2. protocol routes, SDK, body capture
await dbsc.bind(res, req.sessionID, { userId });     // 3. in your login route
app.use(dbsc.protect(["/api/*"]));                   // 4. guard by path
```

```html
<script type="module" src="/dbsc-client/auto.js"></script>   <!-- or ${dbsc.clientScript()} -->
```

On express-session + Passport even step 3 goes away: `createDbsc({ storage, ...passportSession() })` binds on the first request after each login. Other auth libraries get the same through `bindOnLogin` ([recipes](./docs/recipes.md)).

## Quick start

```ts
import express from "express";
import session from "express-session";
import { createDbsc } from "dbsc-toolkit/express";
import { MemoryStorage } from "dbsc-toolkit/storage/memory";

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET!, resave: false, saveUninitialized: false }));

const dbsc = createDbsc({
  storage: new MemoryStorage(),             // Redis/Postgres in prod
  expectSessionId: (req) => req.sessionID,  // ties the device binding to this login
});
dbsc.install(app);                          // before your routes and body parsers
app.use(express.json());                    // keeps working on guarded routes

app.post("/login", async (req, res) => {
  const user = await checkPassword(req.body);
  await dbsc.bind(res, req.sessionID, { userId: user.id });   // the one new line
  res.json({ ok: true });
});

app.use(dbsc.protect(["/api/*"]));          // every /api/ route needs a bound device + proof
app.post("/api/payment", payHandler);
```

In the page, `dbsc.clientScript()` (or the tag above) registers the device key, refreshes it, and signs every same-origin `fetch()` under the protected paths. Bundled apps call `startDbsc()` from `dbsc-toolkit/client`; React apps call `useDbsc()` from `dbsc-toolkit/react`.

Not sure it's wired right? `npx dbsc-toolkit doctor https://your-site` checks the deployment from outside, and with a signed-in cookie it replays that cookie without a proof to confirm the guard turns it away. Every `403` also explains itself: a `code` plus a plain-language `hint`, and an `X-Dbsc-Debug` header in development.

Full walk-through: **[docs/quickstart.md](./docs/quickstart.md)** · existing apps: **[docs/guide.md](./docs/guide.md)** · `npx dbsc-toolkit init` prints the setup for your framework.

### Any framework

The protocol lives in a framework-agnostic core — plain functions plus a `StorageAdapter`, no HTTP-layer assumptions. The adapters are thin wrappers; pick yours:

| Framework | Import |
|---|---|
| Express | `dbsc-toolkit/express` |
| Fastify | `dbsc-toolkit/fastify` |
| Hono (Node, Bun, Deno, Workers) | `dbsc-toolkit/hono` |
| Next.js (App Router) | `dbsc-toolkit/nextjs` |
| NestJS | `dbsc-toolkit/nestjs` |
| Koa | `dbsc-toolkit/koa` |
| SvelteKit | `dbsc-toolkit/sveltekit` |
| Electron (main process) | `dbsc-toolkit/electron` |
| Any other server (raw `node:http`) | `dbsc-toolkit/node` |
| [Better Auth](https://better-auth.com) | `@dbsc-toolkit/better-auth` |

**No adapter for your framework? You can still use it.** Every adapter is a thin shell over the same core, so any HTTP framework on Node works — wire the core in directly:

```ts
import {
  handleRegistration, handleRefresh,
  handleBoundRegistration, handleBoundRefresh,
  verifyBoundProof,        // your requireProof() equivalent
  issueChallenge, buildRegistrationHeader,
  type StorageAdapter,     // the only interface you implement
} from "dbsc-toolkit";
```

The generic `dbsc-toolkit/node` adapter is exactly this over raw `node:http`. Complete example: [docs/adapters.md](./docs/adapters.md#writing-your-own-adapter).

## How it compares

| | Plain cookies | JWT (bearer) | Native DBSC (Chrome 145+) | **dbsc-toolkit** |
|---|:---:|:---:|:---:|:---:|
| Replay-resistant (stolen cookie from another device) | ❌ | ❌ | ✅ | ✅ |
| Works on Chrome / Edge / Brave | ✅ | ✅ | ✅ (TPM) | ✅ |
| Works on Firefox / Safari / mobile / no-TPM | ✅ | ✅ | ❌ | ✅ (polyfill) |
| Per-request body-hash proof vs MITM | ❌ | ❌ | ❌ | ✅ |
| Captured-proof replay defense | n/a | ❌ | n/a | ✅ (replay cache) |
| Bearer/access-token replay (DPoP, RFC 9449) | n/a | ❌ | n/a | ✅ (`dbsc-toolkit/dpop`) |
| Multi-subdomain binding | loose | loose | ❌ | ✅ (`cookieScope: "site"`) |
| Better Auth integration | n/a | n/a | n/a | ✅ (plugin) |

DBSC complements your existing auth (passwords, MFA, sessions, JWTs) — it closes *replay after issue*, the gap none of them cover. More: [docs/security/threat-model.md](./docs/security/threat-model.md).

## Security at a glance

Defended:

- ✅ Cookie theft replayed from another device
- ✅ Stolen bearer tokens (same category)
- ✅ XSS reading `document.cookie`
- ✅ Network capture / TLS-stripping proxy
- ✅ Server log leakage
- ✅ MITM body substitution (signed body hash)

Not defended (be honest about the boundary):

- ⚠️ On-device malware reading the browser profile — only the `dbsc` tier (TPM) defeats this; the `bound` polyfill key is on disk
- ⚠️ Browser/OS compromise, rogue extension with `subtle.sign` access

Full STRIDE analysis: [docs/security/threat-model.md](./docs/security/threat-model.md) · best practices: [docs/security/best-practices.md](./docs/security/best-practices.md).

Report a vulnerability privately through [SECURITY.md](./SECURITY.md). Two advisories have been published so far, both fixed and released: [GHSA-vmr3-pg4h-7f99](https://github.com/SulimanAbdulrazzaq/dbsc-toolkit/security/advisories/GHSA-vmr3-pg4h-7f99) (high, fixed in 2.15.0) and [GHSA-8r9f-mhxv-83w4](https://github.com/SulimanAbdulrazzaq/dbsc-toolkit/security/advisories/GHSA-8r9f-mhxv-83w4) (medium, fixed in 2.15.2).

## Protection tiers

Every session carries a `tier`. You don't gate on it directly — `requireProof()` does the enforcement — but it tells you how the binding was achieved on a given browser.

<p align="center">
  <img src="./assets/tier.png" width="760" alt="dbsc (TPM-backed), bound (Web Crypto polyfill), and none">
</p>

`dbsc` is hardware-backed (TPM / Secure Enclave). `bound` is the Web Crypto polyfill (non-extractable IndexedDB key). `none` is an unbound or stale session. Detail: [HOW-IT-WORKS.md](./HOW-IT-WORKS.md).

The polyfill is on by default. To run native DBSC only (Chromium 145+, no `bound` tier), pass `bound: false` — the `/dbsc-bound/*` routes don't mount and `requireProof()` relaxes to the native binding.

Leave `boundCookieTtl` at its 10-minute default or set it to at least 5 minutes. Chrome refreshes the bound cookie 120 seconds before it expires and signs at most 6 times per site in 9 minutes, so a shorter lifetime runs out the quota and Chrome starts sending requests without the bound cookie. Details: [troubleshooting](./docs/troubleshooting.md#chrome-stops-sending-the-bound-cookie-after-a-few-minutes).

## Optional: DPoP for bearer tokens (RFC 9449)

DBSC binds a session **cookie**. If you hand out **bearer / access tokens** for an API, those have the same replay problem a cookie does — copy the `Authorization` header, use it anywhere. DPoP closes that the same way: bind the token to a device key and require a per-request `DPoP` proof. It ships as a separate import, off the default path, so projects that don't use it pay nothing.

```ts
import { dpopConfirmation } from "dbsc-toolkit/dpop";
import { requireDpop } from "dbsc-toolkit/express";

// at issue time — bind the token to the device key:
const { jkt } = await dpopConfirmation(deviceJwk);
const token = signAccessToken({ sub, cnf: { jkt } });   // your JWT lib

// on the resource route — verify the proof and the binding:
app.get("/api/resource", requireDpop({ getBoundJkt }), handler);
```

`requireDpop` is exported from every adapter (Express, Fastify, Hono, Next.js, NestJS, Koa, SvelteKit, Electron, `node:http`). A failed check answers `401` with `WWW-Authenticate: DPoP`. Always pass `getBoundJkt` so the presented token is bound to its key — see [docs/dpop.md](./docs/dpop.md) and [spec/10-dpop.md](./spec/10-dpop.md).

## Ecosystem

| Package | What it is |
|---|---|
| `dbsc-toolkit` | Core + adapters for Express, Fastify, Hono, Next.js, NestJS, Koa, SvelteKit, Electron & raw `node:http`; memory/Redis/Postgres storage |
| `dbsc-toolkit/dpop` | Optional DPoP (RFC 9449) — bind bearer/access tokens to a device key |
| `dbsc-toolkit/client` | Browser SDK + Web Crypto polyfill (`startDbsc()`, or `/dbsc-client/auto.js`) |
| `dbsc-toolkit/react` | `useDbsc()` hook |
| `npx dbsc-toolkit` | `doctor` (check a live site) and `init` (print your setup) |
| [`@dbsc-toolkit/better-auth`](./packages/better-auth/) | First-class [Better Auth](https://better-auth.com) plugin — binds every sign-in method automatically |

```ts
// Better Auth — one plugin line, works on every framework:
import { dbsc } from "@dbsc-toolkit/better-auth"   // auth.ts → plugins: [dbsc()]
```

## Protocol & spec

The wire protocol is documented as a language-neutral spec in [`spec/`](./spec/): header formats, JWS and JSON shapes, the storage and cookie contracts, error codes, and real test vectors. `dbsc-toolkit` is the reference implementation — the spec is what lets a conforming DBSC server be built in any language, not just Node.

- [`spec/README.md`](./spec/README.md) — start here
- [`spec/02-native-protocol.md`](./spec/02-native-protocol.md) — the native Chromium flow on the wire
- [`spec/09-conformance.md`](./spec/09-conformance.md) — what "conforming" means and how to verify it

## Roadmap

- [x] Express, Fastify, Hono, Next.js adapters
- [x] Memory, Redis, PostgreSQL storage
- [x] Web Crypto polyfill (Firefox / Safari / mobile / older Chromium)
- [x] Per-request proof + body signing + replay cache
- [x] Multi-subdomain binding (`cookieScope: "site"`)
- [x] Better Auth plugin
- [x] NestJS, Koa, SvelteKit, Electron & generic `node:http` adapters
- [x] DPoP (RFC 9449) for bearer-token binding
- [x] One-tag client, path-based `protect()`, bind-on-login, `doctor` CLI, React hook
- [ ] Bun / Deno native paths
- [ ] Third-party security audit

## Subpath imports

| Import | What it is |
|---|---|
| `dbsc-toolkit` | Core: types, crypto, protocol handlers, framework-agnostic |
| `dbsc-toolkit/express` · `/fastify` · `/hono` · `/nextjs` · `/nestjs` · `/koa` · `/sveltekit` · `/electron` · `/node` | Framework adapters |
| `dbsc-toolkit/dpop` | Optional DPoP (RFC 9449) verifier + `requireDpop` per adapter |
| `dbsc-toolkit/client` | Browser SDK + polyfill |
| `dbsc-toolkit/client/auto` | Side-effect import that calls `startDbsc()` |
| `dbsc-toolkit/react` | `useDbsc()` hook |
| `dbsc-toolkit/storage/{memory,redis,postgres}` | Storage adapters |

## Docs

- **Docs site:** <https://sulimanabdulrazzaq.github.io/dbsc-toolkit/>
- **Protocol spec (language-neutral):** [spec/](./spec/) · [conformance](./spec/09-conformance.md) · [test vectors](./spec/vectors)
- **Other languages — PHP:** [report-uri/dbsc-php](https://github.com/report-uri/dbsc-php) (independent implementation, cross-validated against these vectors)
- **Concepts & protocol:** [HOW-IT-WORKS.md](./HOW-IT-WORKS.md)
- **Getting started:** [docs/quickstart.md](./docs/quickstart.md)
- **Add to an existing app:** [docs/guide.md](./docs/guide.md)
- **Per-request signing & replay cache:** [docs/request-signing.md](./docs/request-signing.md)
- **Bound polyfill wire protocol:** [docs/polyfill.md](./docs/polyfill.md)
- **API reference:** [docs/api-reference.md](./docs/api-reference.md)
- **Adapters (+ build your own):** [docs/adapters.md](./docs/adapters.md)
- **Storage:** [docs/storage.md](./docs/storage.md) · **Deployment:** [docs/deployment.md](./docs/deployment.md)
- **Security:** [threat model](./docs/security/threat-model.md) · [best practices](./docs/security/best-practices.md)
- **Troubleshooting:** [docs/troubleshooting.md](./docs/troubleshooting.md)

## Status

Verified end-to-end on Chrome 147 / Windows / TPM 2.0. Native DBSC rolls out on Windows from Chrome 145 (TPM) and on macOS from Chrome 147 (Secure Enclave), both as gradual rollouts — a recent enough Chrome on supported hardware reaches `tier: "dbsc"` on either OS. The polyfill covers every other browser with Web Crypto + IndexedDB. No third-party security audit yet — see [HOW-IT-WORKS.md#production-readiness](./HOW-IT-WORKS.md#production-readiness).

## License

Apache 2.0
