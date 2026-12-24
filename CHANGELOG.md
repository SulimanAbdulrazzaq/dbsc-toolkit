# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [2.16.3] — 2026-12-24

Documentation and example release. No library code changes.

### Fixed

- The Express example set `boundCookieTtl` to 60 seconds, which is too short for Chrome's DBSC signing quota. Chrome refreshes a bound cookie from 120 seconds before it expires and signs at most 6 times per site in 9 minutes, so with a 60-second cookie the quota ran out within minutes and Chrome began sending requests without the bound cookie. The example now uses 5 minutes. The library default, 10 minutes, was not affected. Reported in #46.
- The troubleshooting guide suggested testing refresh with `boundCookieTtl: 60 * 1000`. It now explains the signing quota and says to keep the lifetime at 5 minutes or more, and the README, guide and API reference point to that explanation.

## [2.16.2] — 2026-11-14

Documentation release. No code changes.

### Fixed

- The docs described the polyfill's stored key as an "encrypted key blob" protected by the OS keystore. That overstated it. `extractable: false` only stops JavaScript from exporting the key; the browser still writes the key material into the profile directory in software. `docs/polyfill.md`, the threat model and `SECURITY.md` now say so. The guidance is unchanged: the `bound` tier does not stop malware that can read the browser profile, and only the `dbsc` tier does.
- Two blog posts and the pull request template said Chrome 146 where the rest of the docs say 145. Chrome shipped DBSC in 145 on Windows, and Google announced public availability with 146.

### Changed

- The README links the docs site, the live demo and the security policy under the badges, and lists the published advisories.
- The landing page has a "Live demo" button and a share image.
- The npm description names every adapter, and the package homepage points at the docs site.

## [2.16.1] — 2026-11-14

### Fixed

- The DPoP `Authorization` header was parsed with a regular expression that backtracked in quadratic time on long runs of whitespace (flagged by CodeQL as a ReDoS). It is now parsed by hand, with the same results. Node rejects header values containing line breaks, which made the slow case hard to reach, but only apps using the optional `dbsc-toolkit/dpop` guards ever ran this code.

## [2.16.0] — 2026-11-14

This release is about setup. A full integration used to take seven pieces, two of them documented nowhere obvious; it now takes four calls on the server and one script tag, and the safe configuration is the default one. Everything is backwards compatible.

### Added

- **Configure the login link once.** `createDbsc()` (and `dbscHandle()`, `DbscModule.forRoot()`) take `expectSessionId` / `expectUserId` and apply them to every `requireProof()` and `protect()` the kit builds. Under `NODE_ENV=production`, `createDbsc()` warns when neither is set, and when the storage is `MemoryStorage`.
- **`protect(patterns, { except, methods })`** guards routes by path in one line: `app.use(dbsc.protect(["/api/*"]))`. Next.js and SvelteKit take the same patterns as a `protect` option. The Next.js kit also gains `guard(req)`, a one-call check for route handlers.
- **`bindOnLogin`** starts the binding on the first request after a login, so the login route needs no `bind()` call. It binds only within the registration window of the recorded login time, and never resets a binding already started for that login. `passportSession()` fills everything in for express-session + Passport.
- **One-tag client.** `startDbsc()` from `dbsc-toolkit/client`, or `<script type="module" src="/dbsc-client/auto.js">`, registers the key, refreshes it and signs same-origin `fetch()` calls; a kit's `clientScript()` prints the tag with the protected paths. A login done with `fetch()` triggers registration straight away, so single-page apps need nothing extra.
- **`dbsc-toolkit/react`** with `useDbsc()`, which starts the client and returns its status and tier.
- **`npx dbsc-toolkit doctor <url>`** checks a live site, and with a signed-in cookie replays it without a proof to confirm guarded routes refuse it. **`npx dbsc-toolkit init`** prints the setup for the project's framework and storage.
- **Every 403 explains itself.** Guard rejections carry a stable `code` and a plain-language `hint`; a request with no binding gets `code: "NO_BINDING"`. With `DBSC_DEBUG=1` or `NODE_ENV=development`, the hint is also sent as `X-Dbsc-Debug` and the client logs it to the console.
- The Fastify, Koa and node kits serve the client SDK at `/dbsc-client` like the Express kit. Koa and node `bind()` derive a per-device id for JWT apps, like the other kits.

### Changed

- The Express and Fastify kits copy the body of signed requests before your parsers run, so guarded routes no longer need `express.raw()` or a buffer content-type parser, and `express.json()` keeps working on them. `maxProofBodyBytes` (default 1 MiB) sets the limit.
- `secure` defaults to `false` when `NODE_ENV=development`, so plain-http localhost works without configuration. Every other environment keeps `__Host-` cookies.
- `autoBind` is deprecated in favor of `bindOnLogin`.

### Fixed

- `wrapFetch` signed `FormData` bodies as the text `[object FormData]` and sent that instead of the upload. Bodies are now encoded the way `fetch` would send them, with the matching Content-Type (multipart boundary included), and the hashed bytes are the bytes sent. A `Request` passed as input is signed with its own method, headers and body.

## [2.15.2] — 2026-11-14

A security release for apps that use the `autoBind` option. Apps that bind only with `bind()` / `bindSession()` in their login route are not affected.

### Security

- **`autoBind` could restart a binding.** The middleware called `autoBind` on any request without DBSC cookies and, when it returned a session, started a new binding for it, which deletes that session's device keys. Anyone holding only the app's session cookie could send it without the DBSC cookies, reset the victim's binding, and register a key of their own. `autoBind` now starts a binding only for a session id that has no DBSC session yet; an existing binding is never restarted. A DBSC session expires after `sessionTtl` (24 h by default), so keep that at least as long as your app sessions live. Found in an internal review.

## [2.15.1] — 2026-11-13

### Fixed

- `dbsc-toolkit/fastify` now lists `fastify-plugin` as a dependency. It was imported at runtime but declared only as a devDependency, so the adapter loaded only when another package (usually `@fastify/cookie`) hoisted it, and failed with "Cannot find module 'fastify-plugin'" under strict installers such as pnpm.
- `dbscHandle()` (SvelteKit) is typed with a structural `DbscHandle`, assignable to the `Handle` of both SvelteKit 2 and SvelteKit 3, which moved that type to `@sveltejs/kit/hooks`.

### Changed

- The adapters are now tested against NestJS 12, SvelteKit 3 and Koa 3. Peer ranges are unchanged, so NestJS 10, SvelteKit 2 and Koa 2 remain supported.

## [2.15.0] — 2026-11-13

A security release. It closes several ways a stolen session cookie could still be used, two remote crashes, and a set of adapter bugs found in a full review and in a private report. Upgrade both `dbsc-toolkit` and `@dbsc-toolkit/better-auth` (1.3.0). A GitHub security advisory with the details accompanies this release.

### Security

- **Bind the device to your login.** `requireProof()` only proved that a request came from *some* bound device, so a stolen app cookie sent next to the attacker's own DBSC session passed. New `expectSessionId` / `expectUserId` options reject a mismatch with 403 `SESSION_MISMATCH`. Set one on every guarded route; Better Auth users get `expectBetterAuthSession(auth)`.
- **Polyfill key takeover.** A stolen session cookie was enough to register an attacker's polyfill key on a session that had none yet, including native Chromium sessions before co-registration. Polyfill keys now register only within `boundRegistrationWindowMs` (default 5 min) of the binding's start, and key writes are insert-if-absent.
- **Better Auth plugin.** The protocol routes trusted the DBSC id (the Better Auth session id, which is not a secret) from a cookie alone. They now require the caller's Better Auth session, return the same 401 for unknown and foreign ids, and the binding ends with its Better Auth session (sign-out, revoke, ban, expiry). Reported by Jonas Strassel.
- **Remote crashes.** A malformed proof signature crashed Express servers (unhandled rejection); the node, Koa and Electron adapters crashed on a JSON `null` body or a malformed `Host` header. Express guards now return their promise, signatures are validated as base64url, and the node adapter reads input defensively with size caps.
- **Replay.** The replay cache key included bits of the ECDSA `s` value, so a re-encoded signature replayed once more; it is now keyed on `r`. Replay defense is on by default (`MemoryReplayCache`).
- **DPoP.** A `Bearer` token on a DPoP-guarded route is rejected, and the new `origin` option stops `htu` from being checked against the client-supplied Host.
- **Logout.** Express `revoke()` overwrote the app's own `Set-Cookie` (the app session cookie survived logout); Next.js and SvelteKit did not clear prefixed or Domain cookies.

### Fixed

- Express: routers mounted under a prefix always failed proof verification.
- Next.js: `basePath` and i18n broke route matching and proofs.
- Hono: every successful native registration and refresh returned 500 with `secure: true`.
- SvelteKit: `autoBind` and `registrationCookieTtl` were ignored.
- Native refresh for an unknown session returns 401 and no longer writes a challenge for an arbitrary id; native registration requires an existing session.
- `bind()` starts a clean binding, which fixes re-login on a deterministic (JWT-mode) session id.
- State routes report `dbsc` as soon as a native key exists, in every adapter.
- Guards reject a parsed body when the body hash is required instead of hashing it as empty; NestJS reads `req.rawBody`.
- Rate-limiter keys: Next.js uses `x-real-ip` / the last forwarded hop, Hono trusts `cf-connecting-ip` only on Workers, node/Koa accept `ipExtractor`.
- Client: refresh applies the server clock offset, retries with backoff, and reports `local-key-missing` when site data was cleared.
- Redis keys expire with their session; Postgres gains `deleteExpired()`; telemetry reports the real key algorithm; integer `Max-Age` everywhere.

### Added

- `signQuery` on `requireProof()` and `wrapFetch()` to cover the query string.
- `StorageAdapter.setBoundKeyIfAbsent?`, `startBinding`, Electron `result.guard()`.

### Upgrade notes

- Load the client SDK on the page users reach after sign-in, so the polyfill key registers inside the 5-minute window. Sessions that miss it stay unbound until the next sign-in.
- Spec change for other implementations: the per-request replay key is now `<sessionId>.<ts>.<base64url(r)>` (spec 04), and refresh for an unknown session is 401 (spec 02).

## [2.14.1] — 2026-06-25

### Fixed

- **Removed `freshProof` — it relied on a mechanism the DBSC protocol does not
  provide.** 2.14.0 made `requireProof()` answer a proofless `dbsc` request with `403`
  + `Secure-Session-Challenge` on the assumption that Chrome would re-sign with the
  hardware key and retry the same resource request. It does not: per the W3C spec and
  Chrome's documentation, the proof-of-possession step fires **only** when the
  short-lived cookie expires and Chrome calls the refresh endpoint — never on an
  ordinary route like `GET /profile`. The result was that native-only guarded routes
  returned **403 forever on the user's own device**. The `freshProof` option, the
  `guardNativeProof` core helper, and the per-adapter handshake wiring are all removed.
- **Native-only `requireProof()` relaxes a `dbsc` session again (all adapters).** With
  the polyfill off (`bound: false`), a native `dbsc` session passes on its hardware
  binding. Native DBSC protects the session by cookie rotation (Chrome re-proves the
  TPM/Secure Enclave key at the refresh endpoint each `~boundCookieTtl`), so a stolen
  cookie stops working within one rotation. For per-request rejection of a stolen
  cookie, run with the polyfill on (the bound key signs every guarded request) or use
  DPoP for token-bound APIs. The `bound: true` default deployment is unaffected.

## [2.14.0] — 2026-06-23

### Added

- **`requireProof({ freshProof })` — per-request hardware proof (all adapters).** On
  a native `dbsc` session the guard can now demand a *fresh* TPM/Secure Enclave proof
  per request via the W3C 403-challenge handshake, instead of trusting the rotated
  cookie. A proofless request gets `403` + `Secure-Session-Challenge`; Chrome
  re-signs with the hardware key and retries the same URL with
  `Secure-Session-Response`, which is verified against the stored native key. A
  stolen cookie has no hardware key, so it is rejected per request — closing the
  refresh-cycle replay window **without the polyfill**. Wired into Express, Fastify,
  Hono, Koa, Next.js, SvelteKit, NestJS, raw `node:http` and Electron. New core
  helper `guardNativeProof()` backs it. Verifies key possession, not body integrity
  (for body-hash binding use the polyfill `bound` tier's `signBody`).
  - The SvelteKit guard now returns a `Response` for the handshake (return it from
    your handler); it still returns `void`/throws otherwise.
  - The Next.js `requireProof` takes `secure` / `cookieScope` / `cookieDomain` so the
    challenge cookie matches your binding cookies (it has no shared context).

### Changed

- **Native-only default is now fail-closed (all adapters).** With the polyfill off
  (`bound: false`), `requireProof()` previously *relaxed* a `dbsc` session — a bare
  cookie passed, leaving the refresh-cycle replay window open. It now defaults to
  the `freshProof` handshake above, so a stolen cookie is rejected per request.
  With the polyfill on (the default deployment) nothing changes — the co-registered
  bound key already proves each request, so no native challenge is issued unless you
  pass `freshProof: true` explicitly (a hardware roundtrip every request — reserve
  for the most sensitive routes). To restore the old relax-to-cookie behavior on a
  route, pass `requireProof({ freshProof: false })`.

## [2.13.3] — 2026-06-23

### Fixed

- The `requireProof()` guard in the **Express, Fastify, and Hono** adapters
  memoized its inner proof handler on the first request, locking in that request's
  `boundEnabled` value for the lifetime of the guard. A single guard serving
  requests whose `boundEnabled` differs between requests — e.g. two kits (one with
  `bound: true`, one with `bound: false`) dispatched per request — would then apply
  the wrong relax decision: a native (`bound: false`) session could be wrongly
  required to send a per-request proof (`MISSING_PROOF`), or a bound session could
  be wrongly relaxed. The relax decision is now resolved on every request in all
  three adapters. The Koa, Next.js, raw `node:http`, SvelteKit and Electron guards
  already resolved it per request and were unaffected. Single-kit apps were
  unaffected regardless; only setups mixing both modes behind one guard hit this.

## [2.13.2] — 2026-06-22

### Fixed

- Removed the non-standard `id` parameter from the `Secure-Session-Registration`
  header. The W3C draft defines no `id` on that header — the bound cookie name is
  carried by the JSON registration response (`credentials[].name`), and `id` is
  defined only on `Secure-Session-Challenge`, where it names the session
  identifier. Chrome ignored the stray parameter, so this is a wire-format
  cleanup with no behavior change. `buildRegistrationHeader`'s `cookieName` option
  is now a deprecated no-op (still accepted so callers compile). The conformance
  vector `spec/vectors/registration-header.json` and the protocol docs were
  corrected to match. Caught by an independent PHP implementation cross-checking
  the vectors — thanks to Scott Helme (Report URI).

## [2.13.1] — 2026-06-20

### Fixed

- Corrected the native-DBSC platform claims across the docs and demos to match
  Chrome's published rollout: native DBSC ships on **Windows from Chrome 145**
  (TPM) and on **Apple Silicon macOS from Chrome 147** (Secure Enclave), both as
  gradual rollouts. Earlier copy variously said "146+" or implied macOS was
  unsupported. The browser badge in both example apps is now OS- and
  version-aware: it expects `tier: "dbsc"` on Windows and on macOS Chrome 147+,
  and the polyfill elsewhere. A Mac on an older Chrome — or one the gradual
  rollout hasn't reached yet — still reads `"bound"`, which is expected.
- Hardened a late-native-arrival race in the Express `/dbsc-bound/state` handler:
  if the polyfill registered before Chrome's native key landed, the session row
  could stay pinned at `tier: "bound"` until the next native refresh. The state
  route now reports `tier: "dbsc"` whenever a native key exists, so the client SDK
  resolves the native tier immediately instead of waiting.

## [2.13.0] — 2026-06-17

### Added

- **Electron adapter** at `dbsc-toolkit/electron` — the Electron main process can
  now act as the DBSC server for the web app in its `BrowserWindow`.
  - `createElectronDbsc()` returns the full raw-`node:http` kit plus
    `protocolHandler()`, a `(request: Request) => Promise<Response>` that mounts
    the protocol on an Electron custom scheme via `protocol.handle`. The bridge
    shims `Request`/`Response` onto the existing node handler, so no protocol
    logic is duplicated. `protocolRoute(request)` returns
    `{ handled, response, session }` when you need to branch on the session.
  - The whole `dbsc-toolkit/node` surface (`dbsc`, `bindSession`,
    `getDbscSession`, `requireProof`, `requireDpop`, `createDbsc`) is re-exported
    for running an ordinary localhost server in the main process.
  - `electron` is an optional peer dependency; the adapter imports no Electron
    types (it uses the global `Request`/`Response`), so installing it is not
    required to build.
  - Expected tier in a stock Electron build is `bound` (the Web Crypto polyfill,
    driven by `dbsc-toolkit/client` in the renderer); native `dbsc` only when the
    build enables DBSC and a hardware key store is present. Documented in
    `docs/adapters.md`.

## [2.12.0] — 2026-06-16

### Added

- **Optional DPoP (RFC 9449) support**, a separate, opt-in layer that binds a
  bearer/access token to a device key — the token-shaped sibling of DBSC's cookie
  binding. Ships at `dbsc-toolkit/dpop`, off the default import, so projects that
  don't use it pull in nothing extra.
  - `verifyDpopProof()` runs the full §4.3 verification: `typ`/`alg`, signature
    against the embedded public `jwk` (private members rejected), `htm`,
    normalized `htu`, `iat` window, single-use `jti`, and — when a token is
    presented — `ath` plus the RFC 7638 `cnf.jkt` binding.
  - `dpopConfirmation(jwk)` returns the `{ jkt }` to embed as a token's `cnf.jkt`
    at issue time; `jwkThumbprint` / `accessTokenHash` are exposed too.
  - A `requireDpop` guard on every adapter (Express, Fastify, Hono, Next.js, Koa,
    SvelteKit, `node:http`; NestJS via `createDbscDpopGuard`). A failed check
    answers **401** with `WWW-Authenticate: DPoP`.
  - Reuses the existing `ProofReplayCache` for `jti` replay defense and the
    existing `jose` crypto — no new storage concept, no second crypto stack.
  - Token binding is required by default: a presented token with no bindable
    `cnf.jkt` is rejected as `DPOP_TOKEN_BINDING_REQUIRED`; running unbound
    (`requireTokenBinding: false`) must be an explicit, deliberate choice.
- **Spec**: a new normative `spec/10-dpop.md`, three round-trip-verified vectors
  (`dpop-proof.json`, `dpop-bound-token.json`, `dpop-htu-normalization.json`), a
  "DPoP-conforming" level in the conformance doc, and the `DPOP_*` error codes in
  the catalog.
- **Better Auth**: an opt-in `dpop` option and a `dbscDpop` helper to bind tokens
  and guard resource routes. Default behavior is unchanged when `dpop` is unset.
- A **stolen-bearer-token** demo path in `examples/express`, mirroring the
  existing stolen-cookie flow.

### Note

The server-provided nonce (`DPoP-Nonce` / `use_dpop_nonce`) is intentionally not
in this release; the `jti` single-use check plus the `iat` window are the replay
defense. DPoP at the OAuth token endpoint is out of scope — this is the
resource-server side.

## [2.11.0] — 2026-06-15

### Added

- **Four new framework adapters**, each a thin wrapper over the existing core:
  - `dbsc-toolkit/node` — a generic raw `node:http` handler that works with any
    server exposing Node's request/response objects. The foundation the Koa
    adapter builds on.
  - `dbsc-toolkit/koa` — Koa middleware (delegates to the `node:http` handler).
  - `dbsc-toolkit/sveltekit` — a `handle` hook plus `bindSession` / `requireProof`
    for actions and `+server` handlers.
  - `dbsc-toolkit/nestjs` — `DbscModule.forRoot()`, `DbscService`, and a
    `DbscGuard` route guard (Express platform).
  - All honor the `bound` option and the per-request `requireProof()` guard
    exactly like the existing adapters. New peer deps (`koa`, `@nestjs/common`,
    `@nestjs/core`, `@sveltejs/kit`) are optional.

### Changed

- Repositioned the README and the landing page around "DBSC for Node.js — works
  with any framework": the framework-agnostic core is surfaced as the throughline,
  with the adapters as conveniences and a documented path for wiring the core into
  anything. No API changes.

## [2.10.0] — 2026-06-07

### Added

- **`bound` option to run native DBSC only.** Pass `bound: false` to any
  adapter (`dbsc()` / `createDbsc()`) to disable the Web Crypto polyfill.
  The three bound routes are not mounted; `/dbsc-bound/state` still answers
  `phase: "unbound"` so a loaded client SDK stands down cleanly. Non-Chromium
  browsers stay at `tier: "none"`, and `requireProof()` auto-relaxes so a
  native `dbsc`-tier session passes without a per-request bound proof
  (relying on the refresh-cycle binding). Default stays `true` — existing
  behavior is unchanged. Native-only mode suits managed fleets that can
  mandate a Chromium build with a hardware key store.

### Changed

- README now leads with the two-layer identity: a language-neutral protocol
  spec (`spec/`) plus this Node.js reference implementation. Docs across
  `bound-polyfill`, `api-reference`, `per-request-signing`, and HOW-IT-WORKS
  cover the new option and the `requireProof()` auto-relax.

## [2.9.12] — 2026-06-06

### Added

- **Protocol specification.** A language-neutral spec lives in `spec/`
  (Protocol 1.0): the native Chromium flow, the bound Web Crypto polyfill,
  per-request proofs, the storage and cookie contracts, the error catalog,
  and conformance levels. It is extracted from the verified implementation,
  so a conforming DBSC server can be built in any language — not just Node.
- **Test vectors.** `spec/vectors/` ships real, round-trip-verified fixtures
  (registration and refresh JWS, bound registration/refresh, per-request
  proof, the registration header string) for checking an implementation
  against the reference without a browser.

### Changed

- README gained a "Protocol & spec" section pointing at `spec/`. The spec
  tree is repo-only and is not part of the published npm package. Docs only —
  no code changed.

## [2.9.11] — 2026-06-03

### Changed

- **README polish.** Unified the Chromium version floor to 145+ everywhere
  (some sections still said 146, a contradiction worth fixing in a
  security project). Added a "Why DBSC Toolkit exists" positioning
  section and an "Integration in 3 lines" snippet above the quick start.
  Dropped the empty "Used by" placeholder and refreshed the Better Auth
  one-liner in the Ecosystem section to the 1.0 plugin shape. Docs only —
  no code changed.

## [2.9.10] — 2026-06-02

### Changed

- **README rewritten for a first-time reader.** Cut from ~350 lines to a
  scannable front page: a banner, a problem/solution opener with an ASCII flow
  diagram, a demo GIF, a "what a stolen cookie gets the attacker" image, a
  protection-tiers image, a tighter comparison table, an ecosystem section, and
  a roadmap. The heavy detail (failure modes, full security model, production
  checklist, tier deep-dive) moved into the existing `docs/` pages — nothing
  was deleted, only relocated. Docs/presentation only; no code or API change.

## [2.9.9] — 2026-05-31

### Changed

- **Surfaced the framework-agnostic core in the README.** Added a "Not on
  Express?" section to the quick start showing the core handlers
  (`handleRegistration`, `verifyBoundProof`, `issueChallenge`,
  `buildRegistrationHeader`, the `StorageAdapter` interface) imported straight
  from `dbsc-toolkit`, with a link to the raw-`http` example in
  `docs/adapters.md`. The signal that the core works without any framework
  adapter was previously near the bottom of the README; it now sits on the
  first screen. Docs only — no code changed.

## [2.9.8] — 2026-05-25

### Changed

- **README tightened up.** Shorter, less marketing-flavored, fewer
  superlatives. Softened the "every other DBSC implementation" claim
  to "most other DBSC implementations focus on native browser support
  only." Trimmed the JWT section. Replaced the bullet checkmarks
  under "Why dbsc-toolkit" with prose. The Comparison table, version
  references, TPM/Secure Enclave specifics, and the Render war story
  in the failure-modes list are unchanged.

## [2.9.7] — 2026-05-24

A CodeQL-driven cleanup release. The scanner surfaced 18 alerts; 13 were
false positives on test fixtures and the demo (rate-limit warnings on
unit-test routes, JWT "clear-text storage" warnings on a token that's
supposed to be base64-not-encrypted, CSRF middleware on a same-origin
demo). The five real findings are fixed here.

### Fixed

- **`src/core/crypto/jwk.ts:57` polynomial regex.** `b64.replace(/=+$/, "")`
  was flagged as quadratic on a pathological all-`=` input. The input is
  an RSA modulus (≤ ~700 chars in practice), so the regex was safe in
  practice, but a linear charCode scan is both clearer and lints clean.

- **`src/core/bound/verify.ts:27-28` `.buffer.slice()` antipattern.**
  Same Node 22 `ERR_INVALID_ARG_TYPE` family as the wrapFetch and
  proof.ts fixes from v2.9.1 / v2.9.4. `verifyP256Signature` now passes
  the `Uint8Array` directly to `crypto.subtle.verify` — accepts as
  `BufferSource` on every runtime.

- **`src/core/bound/verify.ts:37` "loop bound injection".** The base64url
  decode loop's upper bound came from an attacker-controlled string
  (signature header), but `parseProofHeader` caps the header at 8 KB
  upstream so the loop is bounded server-side before this is reached.
  Rewrote as `Uint8Array.from(bin, (c) => c.charCodeAt(0))` so the
  analyzer sees the linear bound cleanly.

- **`examples/express/src/server.js` bcrypt work factor 10 → 12.** OWASP
  password-storage cheatsheet floor. The demo is throwaway, but it's
  copy-paste territory for anyone reading the example; 12 is the right
  number to mirror.

- **`examples/express/src/server.js` auth rate-limit.** Added an
  in-memory IP rate limiter (30 req/min) on the `/signup`, `/login`,
  `/login-jwt`, `/profile`, and `/payment` routes. The DBSC protocol
  routes already had a real rate limiter wired via `createDbsc()`; the
  app-level auth routes were unlimited. The new limiter is in-memory so
  it doesn't survive a restart — production should swap it for Redis,
  with the demo comment calling that out explicitly.

### Notes

- The "Missing rate limiting" alerts on `src/express/bound-routes.test.ts`
  (10 of them) are CodeQL false positives — they're unit-test fixtures
  spinning up Express servers to verify protocol behavior, not user-facing
  endpoints. Dismissable as won't-fix on the GitHub Security tab.
- The "Missing CSRF middleware" alert on the demo is a false positive:
  every state-changing route is either same-origin POST behind
  `requireProof()` (which signs the body — stronger than a CSRF token) or
  hits an app-level rate limit. Dismissable.
- The "Clear text storage" alert on the JWT-mode cookie is a false positive:
  the demo is specifically demonstrating stateless JWT-mode binding, where
  the JWT's contents are base64 (not encrypted) by design. The HMAC
  signature is what makes it tamper-evident.

## [2.9.6] — 2026-05-24

### Changed

- **Native DBSC support floor bumped from Chromium 145 to Chromium 146** across
  every doc surface, JSDoc, and code comment. Chromium 145 shipped DBSC under
  a flag; Chromium 146 was the first stable release with the protocol enabled
  by default, which matches what every "is this supported here?" reader
  actually wants to know. The runtime check is unchanged — the library has
  never gated on a specific Chromium version, it just speaks the protocol the
  browser speaks. So this is a pure correctness pass on documentation;
  existing deployments need no action.

## [2.9.5] — 2026-05-24

A second-pass audit release. The v2.9.4 audit cycle covered the core crypto
and protocol layers; this pass found two real bugs that the first audit missed
because they only surface on Postgres (no Postgres-backed CI environment), one
real DoS vector on the Hono adapter, and one quiet failure mode in the
telemetry path.

### Fixed

- **Postgres tier CHECK still listed `webauthn` and `hmac`.** `migrations/001_initial.sql`
  has shipped since v1.0.1 with the constraint
  `tier IN ('dbsc', 'webauthn', 'hmac', 'none')`. Those two tiers were removed
  in v2.0.0 along with the WebAuthn / HMAC fallback machinery, but the schema
  was never updated. Any fresh-install Postgres deployment that ran a
  Firefox / Safari / mobile session through the polyfill registration tried
  to write `tier = 'bound'` and got a SQL CHECK constraint violation —
  registration would fail with a generic 500 and bound tier was effectively
  broken on Postgres. v2.9.5 ships `migrations/003_v2_tier_and_challenge_cascade.sql`
  with the corrected constraint, and the `001_initial.sql` file is updated for
  fresh installs. Existing deployments apply 003 to fix in place.

- **Postgres orphan challenges.** `dbsc_challenges` had no `ON DELETE CASCADE`
  back to `dbsc_sessions`, so `revokeAllForUser` (and `revokeSession`) left
  challenge rows behind. The Memory adapter cleans them via process restart
  and the Redis adapter via TTL — only Postgres accumulated them. v2.9.5
  adds the cascading FK and explicitly clears challenges in
  `revokeAllForUser` as defense in depth for deployments that haven't applied
  003 yet.

- **`PostgresStorage.runMigrations()` actually applies the bundled `.sql` files now.**
  The pre-2.9.5 implementation created the `dbsc_migrations` metadata table
  and stopped — the name implied "this applies the migrations" but in fact it
  did not. Developers calling `await storage.runMigrations()` and then a query
  would get a raw `relation "dbsc_sessions" does not exist` error with no
  guidance. v2.9.5 walks the bundled `migrations/` directory in the package
  tarball, applies each `.sql` file in order, and records the name in
  `dbsc_migrations` — already-applied scripts are skipped. Idempotent.

- **Hono adapter silently trusted `X-Forwarded-For` for rate limiting.**
  Express and Fastify honor their framework's `trust proxy` setting. Hono read
  the raw `X-Forwarded-For` header and used it as the rate-limiter key on
  every protocol route. An attacker on a misconfigured proxy chain could spoof
  the header per request to rotate the rate-limit identity and bypass the
  per-IP `checkRegistration` cap. v2.9.5 adds an `ipExtractor` option to the
  Hono kit; the default is a best-effort probe (`cf-connecting-ip` →
  `c.env.requestIP` → raw socket → `"unknown"`) and never silently reads
  client-supplied `X-Forwarded-For`. Apps behind a known proxy that strips
  client-supplied XFF can pass their own extractor.

- **`emit()` swallowed async telemetry-handler rejections.** The function
  caught synchronous throws but ignored rejected promises from
  `onEvent: async (e) => ...`. The error became an unhandled promise rejection
  with no visibility. The auth path was never destabilized (intentional) but
  ops teams could lose events silently. v2.9.5 attaches a `.catch` to the
  returned promise so the rejection is dropped explicitly under the same
  "never crash the auth path" contract.

### Docs

- **`docs/security/best-practices.md`**: the `tier === "dbsc"` exception now
  has a blockquote callout calling out that gating on it locks every
  Firefox / Safari / mobile user out of that route. The previous wording
  hid the trade-off in parenthetical prose.

- **`HOW-IT-WORKS.md` cross-browser table**: explicit "mobile" and
  "Chromium on Linux" rows so readers don't have to infer that the polyfill
  covers them.

## [2.9.4] — 2026-05-24

A four-bug correctness release surfaced by a full codebase audit. None
break the fundamental session-binding guarantee, but Bug 2 silently
disables body-hash verification on Node 22 for `requireProof()` POST
routes — which is the kind of bug that erodes a security library's
honesty if left unfixed.

### Fixed

- **Native registration + refresh now verify `challenge.sessionId === req.sessionId`.**
  `src/core/protocol/registration.ts` and `refresh.ts` were the only two
  spots in the codebase that did not bind a consumed challenge to the
  session it was issued for. The bound-polyfill equivalents
  (`src/core/bound/registration.ts:47`, `src/core/bound/refresh.ts:45`)
  always did. The JTI mismatch check (`claims.jti !== req.expectedJti`)
  was still there, so cross-session replay required the attacker to
  control both JTIs simultaneously — but the asymmetry was a real
  inconsistency. Both files now throw `JTI_MISMATCH` with
  `"challenge does not belong to this session"` if the check fails.

- **`sha256Base64Url` in `src/core/bound/proof.ts` no longer breaks on Node 22.**
  This is the same `bytes.buffer.slice(byteOffset, byteOffset + byteLength)`
  pattern that broke `wrapFetch` and was fixed for v2.9.1 — except v2.9.1
  only fixed the client-side copy. The server-side body-hash path (used
  by `requireProof({ signBody: true })`, which is the default in v2.8+)
  still had the broken pattern. On Node 22, `express.raw()` / Fastify's
  buffer parser hand the middleware a `Uint8Array` view into a larger
  Buffer; `.buffer.slice()` on it produces a type Node 22's undici-based
  SubtleCrypto rejects as `ERR_INVALID_ARG_TYPE`. Net effect: every POST
  route guarded by `requireProof()` would silently fail body-hash
  verification on Node 22 deployments. Fixed by passing a fresh
  `Uint8Array` copy — a clean `BufferSource` on every Node version.

- **`signMessage` in `src/client/index.ts` simplified.** Same
  `.buffer.slice()` antipattern. `TextEncoder.encode()` already produces
  a self-contained `Uint8Array`, so the slice was unnecessary. Now passes
  the `Uint8Array` directly to `crypto.subtle.sign` — SubtleCrypto accepts
  it as a `BufferSource` on every runtime, no juggling.

- **`X-Server-Time` now set on `/dbsc-bound/challenge` in every adapter.**
  Express, Fastify, Hono, and Next.js all emit `X-Server-Time` on the
  state / registration / refresh routes — used by the client SDK's
  `clockSync.recordServerTime()` to correct device clock drift. The
  challenge route was the one bound endpoint missing it. First contact
  for a client with a skewed clock now starts the sync immediately
  instead of after the next round-trip. Also added to Next.js's
  registration route (the only adapter that was also missing it there).

### Verified, not changed

The audit also surfaced several claims that turned out to be false on
direct code reading — documented here so they don't get re-raised:

- The `Set-Cookie` SameSite casing and `cookieAttributesString()`
  output match byte-for-byte across all four adapters. No mismatch.
- The pre-check + `consumeChallenge()` pattern is intentional — the
  pre-check is a fast-fail before the expensive signature step; the
  atomic `consumeChallenge()` (Redis Lua, Postgres row lock) is the
  real gate. Not a race condition.
- `/dbsc-bound/refresh` returning 401 on error is correct. The 403-only
  rule applies to the native `/dbsc/refresh` (Chrome restarts only on
  403). The bound refresh is driven by the JS SDK and reads the status
  directly.

## [2.9.3] — 2026-05-24

### Changed

- **Removed Android Keystore from all docs.** Native DBSC on Android has not
  been verified and the Chromium implementation status on Android is unclear.
  All user-facing copy now says "TPM (Windows) / Secure Enclave (macOS)" for
  the `dbsc` tier. The `bound` polyfill is described as covering "every browser
  with Web Crypto + IndexedDB" — which includes mobile — rather than calling
  out Android Keystore as a native-DBSC destination.
- **README: Quick Example** added at the very top (after the TL;DR blockquote,
  before Contents). Two code blocks — `dbsc.bind()` in the login route and
  `requireProof()` on a sensitive route — so an evaluator sees the API surface
  in 10 lines before anything else.
- **README: Security model section** added before "Going deeper". Explicit
  list of what the library does and does not protect against, and the
  distinction between the `bound` polyfill (remote theft only) and native
  DBSC (also defeats on-device infostealer malware). Builds trust rather than
  over-claiming.
- **README: Contents** updated to include the new Security model link.

## [2.9.2] — 2026-05-24

### Changed

- **README polish.** Five improvements based on evaluator feedback:
  - Removed the "only DBSC implementation" superlative — replaced with
    "among the first to provide a Web Crypto fallback," which is accurate
    without a claim that could expire.
  - Added a **Contents** table of links at the top so readers can jump to
    any section in a now-longer file.
  - Condensed "How it works (the 30-second version)" from a full ASCII
    sequence diagram to a six-step flow line and two short paragraphs.
    The full wire-format diagram lives in HOW-IT-WORKS.md.
  - Added a **Production checklist** section — seven actionable items
    covering HTTPS, storage backend, route guarding, replay cache,
    trust proxy, and the polyfill script tag.
  - Screenshot / GIF deferred (placeholder to be added in a follow-up).

## [2.9.1] — 2026-05-24

### Fixed

- **`wrapFetch` body-hash on Node 22.** `sha256B64Url` was passing a sliced
  `ArrayBuffer` view to `crypto.subtle.digest`. Node 22's undici-derived
  Web Crypto rejects that as `ERR_INVALID_ARG_TYPE`; Node 24 happened to
  accept it. The CI matrix failure on Node 22 (two tests in
  `src/client/index.test.ts`) is now fixed by passing a fresh `Uint8Array`
  copy — a clean `BufferSource` every runtime accepts.

### Changed

- **README rewritten for evaluators.** Lead with TL;DR + "Why dbsc-toolkit"
  + install + quick start before the long-form prose. New sections:
  comparison table (plain cookies vs JWT vs native DBSC vs this), a "why
  not just use JWT?" answer, a 30-second ASCII protocol diagram, and a
  "who is this for?" / "not the right fit if" split. The substance is
  unchanged; the order matches how a developer actually evaluates a
  security library in 30 seconds.

## [2.9.0] — 2026-05-24

Multi-subdomain binding. The last item on `ROADMAP.md` ships.

### Added

- **`cookieScope: "site"` + `cookieDomain`** on every adapter's
  `dbsc({...})` / `createDbsc({...})` / `bindSession({...})` options.
  `"site"` switches the binding cookies from `__Host-` to `__Secure-`
  and adds the supplied `Domain` attribute, so an app split across
  subdomains (e.g. `app.example.com` for the UI, `api.example.com`
  for the API) can share one DBSC binding. The default stays
  `cookieScope: "host"` — `__Host-` cookies with no `Domain`, which
  is the strongest setting and what every app got before this
  release. Both new options are forwarded by `createDbsc().bind()`,
  the auto-bind path, the JWT-mode device cookie, and the registration
  response's `credentials[].attributes` string. See
  [docs/integration-recipes.md](./docs/integration-recipes.md) for the
  reverse-proxy alternative when host-scope is workable.

- **Construction-time validation.** Passing `cookieScope: "site"` without
  `cookieDomain`, or with `secure: false`, throws at `dbsc()` /
  `createDbsc()` time — not silently at request time. A leading dot in
  the domain (`.example.com`) is rejected too. Passing `cookieDomain`
  under host scope is also rejected (it would silently do nothing).

- **`resolveCookieScope`, `resolveCookieNames`, `deviceCookieName`,
  `cookieAttributesString`** exported from `dbsc-toolkit` for adapter
  authors. Used internally by all four shipped adapters; documented in
  `docs/api-reference.md` for anyone writing a fifth.

### Security

- `__Secure-` cookies do not carry `__Host-`'s protection against a
  sibling subdomain setting or overwriting the cookie. Only enable
  `cookieScope: "site"` when a same-origin deployment (or proxying the
  `/dbsc/*` + `/dbsc-bound/*` routes to one origin) is genuinely not
  workable. The validation refuses configurations that would be
  obviously wrong; the trade-off documented above is the residual one.

### Tests

- 7 new tests in `src/core/cookies/options.test.ts` covering scope
  resolution, validation errors, and the attributes string.
- 4 new Express integration tests in
  `src/express/cookie-scope.test.ts` asserting the on-the-wire cookie
  shape in both modes and the construction-time throws.

## [2.8.1] — 2026-05-24

### Fixed

- **`LICENSE` now matches the canonical Apache License 2.0 text from
  apache.org.** Earlier versions shipped a reworded summary that
  declared `"license": "Apache-2.0"` in `package.json` but did not
  carry the full legal text. The notable bits that were missing:
  - Section 1: the full `"Legal Entity"` definition (the (i)/(ii)/(iii)
    control criteria), the `"Work"` / `"Derivative Works"` /
    `"Contribution"` wording, and the `"Not a Contribution"` exclusion.
  - Section 3: the **patent termination clause** — if a downstream user
    sues a contributor for patent infringement on the Work, their patent
    grant terminates. This is one of Apache 2.0's defining clauses; its
    absence in the prior text was the most impactful gap.
  - Section 4(d): the full `NOTICE` file handling rules.
  - Sections 5–9: the trailing legal language (`Notwithstanding the
    above`, trademark customary-use carve-out, `solely responsible`,
    `loss of goodwill / work stoppage`, `indemnify, defend, and hold
    harmless`).
  - The `APPENDIX` and the `Copyright 2026 Suliman Abdulrazzaq` notice.

  No API changes. No code changes. The fix aligns the textual license
  with what `package.json` and the npm registry have always declared.

## [2.8.0] — 2026-05-24

A follow-up to v2.7 that closes the captured-proof replay gap, smooths the
client-side ergonomics, and surfaces a degraded-mode signal that v2.7
silently dropped.

### Added

- **Replay cache for per-request proofs.** v2.7's per-request proof has a
  ±5-minute timestamp window — an attacker who captures one valid signed
  proof off the wire (compromised proxy, log spillage) could replay it for
  up to 5 minutes against the same path. v2.8 adds a `ProofReplayCache`
  interface; when provided, `verifyBoundProof` records the
  `(sessionId, ts, sig-prefix)` tuple after the signature passes and 403s
  any second arrival with `code: "PROOF_REPLAY"`. Three implementations:
  `NoopReplayCache` (default, backward compatible), `MemoryReplayCache`
  (single-process dev), `RedisReplayCache` (multi-process production).
  Wire it on the kit: `createDbsc({ storage, replayCache: new RedisReplayCache(redis) })`.
- **`installFetchInterceptor({ pathPrefixes })`** in the browser SDK. Swaps
  `globalThis.fetch` with a wrapper that routes matching same-origin
  requests through `wrapFetch` and everything else through the original
  fetch. For apps with many guarded routes where calling `wrapFetch` at
  every call site is a footgun. Validation rejects the obvious dangers:
  empty prefixes, bare `"/"` (would sign everything including static
  assets), absolute URL prefixes (would leak the key cross-origin), and
  prefixes missing the leading `/`. Returns an `uninstall` function. For
  small apps, the per-call `wrapFetch(...)` shape stays recommended.
- **`PolyfillMissingEvent`** telemetry. A Chromium-bound session that goes
  past a 60s grace window without registering its polyfill key reads
  `tier: "dbsc"` but every `requireProof()` call 403s — a degraded state
  that previously had no server-side signal. The middleware emits the
  event once per session per process restart so ops can alert on it.
- **`KEY_NOT_FOUND_NATIVE` and `KEY_NOT_FOUND_BOUND` error codes.** The
  generic `KEY_NOT_FOUND` was ambiguous: storage wipe (session is gone,
  user must restart from `/login`) versus missing polyfill key (client
  SDK can re-init without a full logout). The two paths now report
  distinct codes; the legacy `KEY_NOT_FOUND` is kept in `ErrorCodes` for
  any consumer pinned to it.

### Behavior changes

- **`wrapFetch` `signBody` defaults to `true`.** v2.6/2.7 default was
  `false`; `requireProof()` always wants a body hash, so signing by
  default is the safe shape. Apps that called `wrapFetch({ signBody: true })`
  explicitly are unchanged. Apps that called bare `wrapFetch()` on a route
  guarded by `requireProof()` were getting `MALFORMED_PROOF` 403s before
  this change; they now succeed.

### Internals

- Replay-cache wiring threads through every adapter's middleware context
  (`DbscInternal.replayCache`), so `requireProof()` picks it up without
  re-passing.
- A small per-instance `Set<sessionId>` dedups the `polyfill_missing`
  event so it fires at most once per session per process; restarts re-arm
  the set (ops signal, not security gate).

### Notes

- The replay cache key is only recorded **after** the signature verifies.
  An attacker replaying garbage cannot poison the cache and lock out the
  legitimate client.
- The replay TTL is `2 * timestampWindowMs` (default 10 min) — a proof at
  the future edge of the window must remain rejected until the past edge
  closes.
- The Redis adapter uses `SET NX EX` for an atomic single round-trip
  check-and-record. Multi-process safe.

## [2.7.0] — 2026-05-23

This release closes the cookie-replay window on Chromium. A user who reproduced
the scenario end-to-end against the v2.6.1 demo confirmed the failure mode: copy
`__Host-dbsc-session` into a second browser, hit a route guarded by `requireProof()`
on the `dbsc` tier, and the request was let through for the rest of the
refresh cycle (~10 min by default). Native DBSC's TPM key only signs the
refresh challenge — it cannot sign individual requests, and Chrome locks the
TPM key away from JavaScript — so `requireProof()` on a Chromium session had
no per-request signature to verify and just trusted the session row.

This release fixes that by giving Chromium sessions **two keys**: the TPM key
still drives the W3C refresh in the background, and a polyfill ECDSA key (the
same one Firefox/Safari already use) lives in IndexedDB and signs every
request. The polyfill key is generated `extractable: false`, so even with XSS
an attacker cannot exfiltrate it. A stolen cookie now also needs the
non-extractable IndexedDB key — which is what closes the window.

The dev-facing API does not change. `initBoundDbsc()` and `requireProof()`
keep the same signatures. Apps that were already routing `requireProof()`
calls through `wrapFetch({ signBody: true })` (the published guidance) need
no code changes.

### Behavior changes

- **`requireProof()` default flipped.** `allowDbscWithoutProof` now defaults
  to **`false`** (was `true`). Chromium sessions must carry
  `X-Dbsc-Bound-Proof` to pass through, exactly like every other browser. The
  v2.6 default — letting `dbsc` tier through unproved — is what made the
  cookie-replay window observable. The flag is still respected; set it back
  to `true` only if your Chromium client cannot ship the v2.7 polyfill
  co-registration described below.

- **Chromium sessions co-register a polyfill key.** `initBoundDbsc()` no
  longer short-circuits when it sees `tier: "dbsc"` from the server. The
  server now reports a new state phase, `needs-bound-registration`, when a
  native-bound session lacks the polyfill key; the client registers one
  before the call resolves. The outcome the consumer sees stays
  `{ phase: "native-dbsc", tier: "dbsc" }` — the polyfill key is internal.
  Failures during co-registration surface as `skipReason:
  "polyfill-co-registration-failed"` on the outcome so consumers can detect
  the degraded state.

### Added

- **`BoundKey.kind: "native" | "bound"`** — single sessions can now hold both
  rows. `BoundKeyKind` is re-exported from `dbsc-toolkit`.
- **`StorageAdapter.getBoundKey(sessionId, kind?)`** — the new optional
  parameter selects a specific row. Calls without `kind` keep working: the
  adapter prefers the `"native"` row, falling back to `"bound"` — the v2.6
  behavior for code paths that did not care.
- **`StorageAdapter.deleteBoundKey(sessionId, kind?)`** — same shape; without
  `kind` both rows are removed.
- **Postgres migration `002_bound_key_kind.sql`** — adds the `kind` column
  with `DEFAULT 'native'` and migrates the primary key from `(session_id)`
  to `(session_id, kind)`. Non-destructive — every existing row becomes
  `kind = 'native'`, which is the correct interpretation.

### Internals

- Native registration and refresh now read/write `BoundKey` rows under
  `kind = "native"`; polyfill registration and refresh use `kind = "bound"`.
  The `SESSION_ALREADY_REGISTERED` cross-kind collision is gone — registering
  a polyfill key on a session that already has a native key now succeeds, by
  design.
- `requireBoundProof` always verifies against the `kind = "bound"` row,
  regardless of which tier the session is on. That makes the per-request
  enforcement identical across `dbsc` and `bound` tiers.
- Redis storage has a one-shot back-compat read of the v2.6
  `dbsc:key:{sid}` layout; it gets rewritten under the new
  `dbsc:key:{sid}:{kind}` layout the next time the key is set.

### Migration

- **Postgres users:** apply `migrations/002_bound_key_kind.sql` before
  deploying 2.7. Existing rows are preserved.
- **Redis users:** no migration. Legacy keys are read once and rewritten.
- **Memory users:** none (state is in-process).
- **Apps that called `requireProof()` on Chromium without `wrapFetch`** —
  routes will start returning 403 after upgrading the server. Either upgrade
  the client SDK alongside the server (recommended — `wrapFetch` then
  signs with the polyfill key the new client registers automatically), or
  pass `requireProof({ allowDbscWithoutProof: true })` to reinstate the
  v2.6 default for that route.

## [2.6.1] — 2026-05-22

A post-release audit caught one real bug and a few rough edges. All fixed here.

### Fixed

- **JWT multi-device binding no longer collapses.** `deriveSessionId({ userId })` is deterministic, so the same user logging in from two browsers derived the *same* sessionId and bound against the *same* row. The second browser's registration hit `SESSION_ALREADY_REGISTERED`, never bound, and then its refreshes failed the signature check — firing **false `session_stolen` alerts** and breaking the binding. Now the kit's `bind()` on the no-sessionId (JWT) path manages a per-device cookie (`__Host-dbsc-device`) itself and feeds it as the `deviceHint`, so each browser derives its own id and binds independently. `dbsc.bind(res, { userId })` is now correct for multi-device users with no extra code. (Next.js: pass `req` in the bind options so the cookie can be read/set — see the docs.) A JWT app upgrading from 2.6.0 gets the new cookie on the next login; existing JWT bindings re-bind once.

- **`parseCookieHeader` builds a null-prototype map.** A `__proto__` / `constructor` cookie name can no longer be a prototype-pollution vector. Defensive — no known exploit path existed.

- **`base64urlBits` RSA bit-length formula corrected.** The old expression simplified to a no-op; the RSA-2048 minimum-key check still held in practice, but the math is now right.

### Docs

- The Fastify `requireProof()` POST path needs a buffer content-type parser so `req.body` arrives as raw bytes for body-signing — now documented (api-reference, usage, per-request-signing) with a worked example. GET routes are unaffected.
- `createDbsc().install()` sets Express `trust proxy: true`; documented that an app **not** behind a proxy should pass `trustProxy: false`, otherwise `X-Forwarded-For` is client-spoofable and the IP-keyed rate limiter can be bypassed.
- Doc drift swept: stale `~2.4.0` version pin, a dead `pollDbscReady` reference, and the "where the library sits" diagram in HOW-IT-WORKS updated to `createDbsc` / `dbsc.bind` / `requireProof()`.

## [2.6.0] — 2026-05-22

This release is about getting out of your way. Integrating used to mean ~25-50 lines — `trust proxy`, `cookieParser`, `express.json`, a static mount, the middleware, `bindSession`, then a hand-written ~13-line tier-check middleware per protected route, re-passing `storage` to every helper. Two additive features collapse that to a configured kit plus a one-call route guard. No breaking changes — every existing export (`dbsc()`, `bindSession`, `requireBoundProof`) still works.

### Added

- **`createDbsc(config)`** — a single configured kit, exported from every adapter (`dbsc-toolkit/express`, `/fastify`, `/hono`, `/nextjs`). You set storage, `secure`, TTLs, the rate limiter and telemetry **once**; the kit's methods close over that config so nothing is re-passed:
  - `kit.install(app)` — on Express, mounts the whole DBSC surface in one line: the protocol middleware, scoped JSON parsing for the bound routes, the `/dbsc-client` static SDK, and `trust proxy`. Fastify's `install()` registers `@fastify/cookie` (if missing) plus the plugin; Hono's mounts the middleware. Next.js has no app object, so its kit exposes `middleware()` instead.
  - `kit.bind(res, sessionId, { userId })` — `bindSession` with config pre-filled. Omit the `sessionId` (`kit.bind(res, { userId })`) and the kit derives one with `deriveSessionId` — the JWT path, no helper to import.
  - `kit.requireProof()` — the guard below, pre-bound to the kit's storage.

- **`requireProof()`** — the route guard, exported standalone from each adapter and available as `kit.requireProof`. One call, no arguments: it requires the request to come from a bound device and prove it per-request. It **works on every browser** — Chromium's hardware-backed `dbsc` tier passes through (the browser enforces the binding), the software `bound` tier (Firefox / Safari / older Chromium) must carry a signed, body-hashed proof.
  - There is deliberately no "tier level" argument. A `dbsc`-only gate would lock out every Firefox/Safari user; a `bound`-only gate (tier check without a proof) is not actually secure because a stolen cookie rides along between refreshes. `requireProof()` is the one honest answer — and it never sniffs the User-Agent; it reads the *tier*, which is the already-resolved outcome of what the browser cryptographically did.
  - Because the `bound` tier signs the request body, a **POST** guarded route must deliver raw bytes (`express.raw({ type: "*/*" })`) and the client must call `wrapFetch({ signBody: true })`. GET routes have no body and need no parser.
  - A rejection returns 403 with a quota-aware `reason`. Used standalone, the proof path reads storage from the request context the middleware populates — no re-passing (Next.js, which has no shared request context, keeps storage in the call). Optional `requireProof({ allowDbscWithoutProof, timestampWindowMs, storage })` covers the edge cases.

- **`parseCookieHeader`, `noBindingReason`** — new core exports backing the above; useful if you write your own adapter.

### Changed

- **The Express middleware no longer needs `cookie-parser`.** It parses the `Cookie` header itself. Existing `cookie-parser`-based setups keep working; new ones can drop the dependency. This is what lets `install()` be a genuine one-liner.

### Notes

- All four example apps were rebuilt on `createDbsc().install()`. The Express demo's setup shrank by ~15 lines and dropped its `cookie-parser` import.
- `requireBoundProof`, `bindSession`, the raw `dbsc()` middleware, and manual `tier` checks are unchanged — `createDbsc` and `requireProof` are facades over them, not replacements. `requireProof()` is `requireBoundProof` with `signBody: true` and storage auto-picked from the request context.
- ~26 new tests. Suite is now 160, was 134.

## [2.5.0] — 2026-05-22

This release makes JWT-based session systems first-class and closes the post-refresh tier flicker. It's additive — existing callers see no change.

### Added

- **`deriveSessionId()`** — new export from `dbsc-toolkit`. Apps without a server-side session row (NextAuth in JWT mode, iron-session, Lucia stateless, raw JWT cookies) had no stable `sessionId` to hand to `bindSession()`. `deriveSessionId({ userId, deviceHint?, namespace? })` produces a stable, deterministic, opaque id — same input always yields the same id, so the binding made at login is the one looked up on every refresh. SHA-256 of the inputs, base64url-encoded; not a secret, just a stable key. `deviceHint` lets one user have separate per-device bindings (the "active sessions" page pattern).

- **`refreshGraceMs` option on `dbsc({...})`** — default 30000 (30s). A bound cookie's freshness lapses at `lastRefreshAt + boundCookieTtl`, but the browser's next `/dbsc/refresh` lands a moment later. In that gap a `/me`-style poll used to read `tier: "none"`, which SPAs that auto-logout on `tier === "none"` would false-alarm on, once per `boundCookieTtl` cycle. The freshness check now holds the previous tier until `lastRefreshAt + boundCookieTtl + refreshGraceMs`. Set `refreshGraceMs: 0` for the old strict behavior on routes that tolerate no grace. Wired across Express, Fastify, Hono, and Next.js (`getDbscSession` accepts it too).

- **`docs/integration-recipes.md`** — a copy-paste cookbook for the session systems large apps actually run on: express-session, NextAuth (JWT mode, via `autoBind` + `deriveSessionId`), iron-session, Lucia (DB and stateless), OAuth/SSO callbacks, per-device bindings, rate limiting, telemetry/alerting, and a "when NOT to use DBSC" section (mobile, server-to-server, API keys).

- **`ROADMAP.md`** — public list of planned-but-not-shipped features.

### Notes

- `cookieScope` appears in `DbscOptions` as a reserved field. `"site"` (multi-subdomain `__Secure-` cookies) is **not yet implemented** — it changes the cookie-prefix security model and is deferred to its own focused release. See ROADMAP.md. Passing `"site"` today has no effect; the default `"host"` is the only active mode.

- 7 new `deriveSessionId` tests + 2 `refreshGraceMs` tests. Suite is now 134, was 113.

## [2.4.0] — 2026-05-22

This release closes a handful of audit findings — a couple are real, the rest are hygiene. Nothing on the wire format moves; the visible behaviour change is that native `/dbsc/refresh` now returns 403 instead of 401 on a bad signature, which is what the spec asked for in the first place.

### Fixed

- **`signBody` server semantics no longer drift from the client.** `verifyBoundProof` used `signBody === true || bodyBytes?.byteLength > 0` to decide whether to demand a `bh=` field. Two ways that goes wrong: an adapter author passing `bodyBytes` defensively without setting `signBody` silently flips on body verification, and a caller setting `signBody: true` without supplying `bodyBytes` hashes an empty buffer and almost always 403s the route with no useful error. Now the check is exactly `signBody === true`, callers must supply `bodyBytes` when signing, and a stray `bh=` on the wire with `signBody: false` is rejected as `MALFORMED_PROOF` rather than ignored. The client (`wrapFetch`) was updated to always hash and emit `bh=sha256("")` for empty bodies when `signBody: true` is set, so legitimate empty-body POSTs keep working.

- **Native `/dbsc/refresh` returns 403 on verification failure.** Chromium only restarts the refresh algorithm on 403; a 401 leaves the session in a stuck state. The "missing proof" branch was already correct — this fixes the "proof present but bad" branch on Express, Fastify, Hono, and Next.js. The handler also issues a fresh challenge in the 403 response so the browser can immediately retry. The bound-polyfill refresh route still returns 401 on failure — that path is driven by the client SDK in JavaScript, which reads the status code directly.

- **Bound-polyfill refresh accepts ±5 minutes of clock skew.** Was 60 seconds, which is tight on phones with drifted clocks. The matching default on `requireBoundProof` was already 5 minutes; aligning them removes the surprise.

- **Atomic challenge burn on a bad signature.** Both `handleRefresh` and `handleBoundRefresh` now mark the challenge consumed before throwing on a bad signature. Previously an attacker who could replay couldn't gain access (signature is still bad) but could trigger the demotion path repeatedly and spam telemetry.

- **`parseProofHeader` hygiene.** Rejects duplicate keys (`bh=A;bh=B` used to last-write-win), caps the header at 8 KB and 8 segments, and rejects malformed segments (`novalue` with no `=`).

- **Renamed `RegistrationHeaderOptions.refreshPath` → `registrationPath`.** The old name was wrong — Chrome posts the registration JWS to that path, not the refresh URL. The deprecated alias is kept so adapter authors who copied the field name don't break.

### Docs

- **README quick-start is honest now.** The "6 setup lines" framing was selling a fantasy: a real Express integration needs `trust proxy`, `cookieParser`, `express.json`, and the static-file mount for the polyfill on top of the six DBSC-specific lines. The new quick-start is one copy-paste runnable block with all of them in order, plus a "common failure modes" box covering the four most-asked symptoms (tier always none, registration loops, post-login race, polyfill not loading).
- **`docs/getting-started.md`** no longer mounts `express.text()` on the DBSC routes. The middleware reads the JWS from a header, not the body; the parser line was misleading and made readers think it was a prerequisite.
- **Two timestamp windows are documented as two windows.** `requireBoundProof` and `handleBoundRefresh` both default to ±5 minutes; the CHANGELOG previously claimed only `verifyBoundProof` had widened.
- **`nativeProbeWindowMs: 8000`** is now in `docs/deployment.md` under a cold-start section, with the reasoning. Used to live only in the demo source.
- **Hono body-cache claim softened** in `docs/per-request-signing.md` — v4+ caches but older versions don't, so the doc now tells you to read the body once and parse locally.
- **`bindSession({ secure })`** has a JSDoc warning across all four adapters spelling out that the value must match `dbsc({ secure })` or the middleware can't read the cookies the helper just set.

### Tests

- 6 new tests: signBody/bodyBytes asymmetry rejection, stray `bh` rejection, `parseProofHeader` duplicate-key / length-cap / segment-cap / malformed-segment cases, and an end-to-end check that native refresh returns 403 with both challenge header names on verification failure. Suite is now 113 tests; previous count 107.

### Breaking-ish

The `RegistrationHeaderOptions.refreshPath` rename is the only public-API change, and it's source-compatible — the deprecated field still works. The stricter `parseProofHeader` and `verifyBoundProof` semantics are tighter than before; callers that depended on the permissive behaviour (passing `bodyBytes` without `signBody`, sending `bh` on the wire without `signBody`) will now see `MALFORMED_PROOF` errors instead of silent success. The 401 → 403 change on native refresh is observable to anyone watching network logs; behaviour against real Chromium is strictly better.

## [2.3.1] — 2026-05-21

### Docs

- **README "Choose your protection level per route" table.** After the 6-line setup, the README now leads with a 4-row decision table: route is public → no guard; authenticated action → tier-check; takeover risk → `requireBoundProof()`; moves money → `+ signBody: true`. Each row links to the doc where the full threat boundary and per-framework recipe live. The "which lever do I reach for" question now answers in five seconds of reading instead of cross-referencing three docs.
- Clarification that `signBody` is bound-tier-only by default (in `docs/per-request-signing.md` and `docs/api-reference.md`) — Chromium's native DBSC protocol does not sign request bodies, so demanding `bh=` from Chrome users only makes sense paired with `allowDbscWithoutProof: false` + `wrapFetch({ signBody: true })` on the Chrome side too.

No behavior change; library tarball is byte-identical to 2.3.0 except the bundled README.

## [2.3.0] — 2026-05-21

### Added

- **`clearBoundKey()`** exported from `dbsc-toolkit/client`. Call this on logout to drop the IndexedDB key record so the next login starts from a clean slate. The previous behavior — letting the SDK detect the session mismatch and clear lazily on the next page load — kept working, but was wasted work.
- **`signBody` option on `requireBoundProof()` and `wrapFetch()`**. When enabled, the proof header carries an additional `bh=` field containing the SHA-256 of the request body (base64url). The server verifies the hash before checking the signature. Closes the MITM body-substitution gap for payment / settings routes where the attacker could otherwise capture a valid signature and modify the body. Wired across all four adapters (Express, Fastify, Hono, Next.js).
- **Test coverage**: 52 new tests this release. Client SDK (jsdom + fake-indexeddb): outcome promise, active-poll behavior, clock-skew correction, `wrapFetch` signing, body signing, `clearBoundKey`. Adapter route tests: Express (12), Fastify (8), Hono (8), Next.js (7). Core body-signing tests (5). Total suite: 119 tests, was 67 at the start of 2.3.0 work.
- **CI matrix expanded** to ubuntu-latest + windows-latest + macos-latest × Node 20 / 22 (6 cells, previously ubuntu-only × 2 nodes).
- Minimal `examples/fastify/` and `examples/hono/` runnable demos (no UI, curl-testable). The `examples/express/` demo remains the full visual walkthrough.

### Notes

- Body signing requires the protected route to deliver raw body bytes — see [docs/per-request-signing.md](./docs/per-request-signing.md) for the per-framework recipe (`express.raw({ type: '*\/*' })`, Fastify `addContentTypeParser` with `parseAs: 'buffer'`, Hono's `arrayBuffer()`, Next.js `req.clone().arrayBuffer()`).
- `signBody: false` is the default; existing callers see no change.

## [2.2.0] — 2026-05-21

### Fixed

- **The "no binding after 8s" race on quota-exhausted Chrome — for real this time.** The SDK now actively polls `/dbsc-bound/state` every `pollIntervalMs` (default 1000 ms) during the probe window instead of blocking-sleeping. Chrome attaches `Secure-Session-Skipped` to *subsequent* requests after deciding to skip — not to the /login response — so a single-check short-circuit would miss it on the first state call (typically arrives within 400 ms of /login) and only see it ~1 s later. The poll loop catches the lagging header on the second tick and falls back to the polyfill immediately. Quota-exhausted Chrome now reaches `tier: "bound"` in ~1.5 s instead of 8 s. The same poll also detects successful native registration as soon as it completes, instead of waiting out the full window.

### Added

- **`initBoundDbsc()` resolves with a structured `BoundDbscOutcome`.** Consumers no longer need to poll `/me` to find out what the SDK did. The outcome describes exactly which path was taken: `{ phase: "native-dbsc" }`, `{ phase: "polyfill-bound", skipReason? }`, `{ phase: "unbound" }`, or `{ phase: "error", error }`. Every previous early-return and swallowed error in the SDK now surfaces as a concrete outcome value.
- **`/dbsc-bound/state` includes `nativeSkipped` when Chrome refused.** The state handler in every adapter (Express, Fastify, Hono, Next.js) reads the request's `Secure-Session-Skipped` header and returns the reasons (`quota_exceeded`, `unreachable`, `server_error`) so the SDK knows to fall back immediately.
- **`pollIntervalMs` option on `initBoundDbsc()`.** Default 1000 ms. Minimum 250 ms (smaller values are clamped). Controls how often the SDK re-checks `/dbsc-bound/state` during the probe window.

### Demo

- `pollDbscReady` replaced with `awaitBindingOutcome`. The status banner is now a pure function of the SDK's resolved outcome. New banners cover the quota-exhausted and unreachable cases with actionable hints (Incognito window, network diagnostic) instead of a generic "no binding" message.

### Migration

`initBoundDbsc()` previously returned `Promise<void>`. The 2.2.0 return type is `Promise<BoundDbscOutcome>`. JavaScript callers and TypeScript callers that did `await initBoundDbsc()` or `initBoundDbsc().catch(...)` keep working — the resolved value can be discarded as before. TypeScript callers that explicitly typed the return as `Promise<void>` need to update the type annotation. No wire-format changes; no breaking server-side changes.

## [2.1.1] — 2026-05-21

### Fixed

- **Chrome racing the polyfill on slow networks.** The bound polyfill's `nativeProbeWindowMs` default was 3 seconds. On deployments with cold-start latency (Render free tier is the canonical case) or slow TPMs, native Chrome DBSC registration could land past that window, letting the polyfill register first and pinning the session to `tier: "bound"` even though the browser had full TPM support. Symptom: Chrome users seeing `tier: "bound"` instead of `tier: "dbsc"` on the live demo after the v2.1.0 deploy. Default raised to 5 seconds, which covers normal latency without making Firefox/Safari users wait noticeably longer.

### Demo

- The Render demo now passes `nativeProbeWindowMs: 8000` explicitly. 5 seconds is enough for typical hosts; 8 is the conservative number for the free-tier cold-start case the demo runs on.

## [2.1.0] — 2026-05-20

### Added

- **Per-request signing for the bound tier.** Opt-in feature that closes the cookie ride-along gap on Firefox / Safari / older Chromium. A stolen cookie pasted into a second browser profile cannot reach routes gated with `requireBoundProof()` — the attacker has the cookie but not the private key in the victim's IndexedDB, so the request is rejected even within the freshness window.
- New client export: `wrapFetch()` from `dbsc-toolkit/client`. Returns a fetch-shaped function that adds an `X-Dbsc-Bound-Proof` header signed over `${sessionId}.${METHOD}.${path}.${ts}`. Per-call use only — never assign to `globalThis.fetch`.
- New server export: `requireBoundProof()` from each of `dbsc-toolkit/express`, `dbsc-toolkit/fastify`, `dbsc-toolkit/hono`, `dbsc-toolkit/nextjs`. Verifies the proof header before letting the request through. `tier: "dbsc"` passes through by default (Chromium enforces session validity browser-side); pass `allowDbscWithoutProof: false` to require the proof on native DBSC too.
- New core function: `verifyBoundProof()` from `dbsc-toolkit` for adapter authors and frameworks the library doesn't ship.
- Auto clock-skew correction: the bound endpoints now emit an `X-Server-Time` response header. The client SDK reads it, stores the offset alongside the keypair in IndexedDB, and signs with the corrected time. A user whose device clock is hours off still produces a fresh-enough timestamp. Default acceptance window widened to ±5 minutes.
- New `ErrorCodes`: `MISSING_PROOF`, `MALFORMED_PROOF`.

### Notes

- This is opt-in. Apps that don't import `requireBoundProof()` or `wrapFetch()` are unaffected — the new code lives in isolated files and is never reached by the registration / refresh / state code paths.
- Recommended use is sensitive routes only (payment, admin, password change). Per-request signing has a measurable CPU cost on both sides; do not wrap every fetch.
- The signed message does not include the request body in this release. Active MITM that can substitute bodies within the timestamp window is a separate threat that TLS already prevents for any modern HTTPS app. Body signing is on the roadmap.
- Full design, threat boundary, and integration recipe: [docs/per-request-signing.md](./docs/per-request-signing.md).

## [2.0.2] — 2026-05-20

Docs-only release to refresh the README displayed on npmjs.com. The README was rewritten in `c920e35` to lead with the problem (stolen cookies) before the mechanism, trimmed from 343 to 135 lines, and the production-readiness table moved to `HOW-IT-WORKS.md`. No code changes; safe to upgrade from 2.0.1 with no action required.

## [2.0.1] — 2026-05-20

### Fixed

- **Expose `./package.json` in the `exports` map.** The 2.0.0 demo refactor introduced a `require.resolve("dbsc-toolkit/package.json")` call so the demo can locate `dist/client/` at runtime and serve it as a static file. With strict `exports` and no `./package.json` entry, that resolve throws `ERR_PACKAGE_PATH_NOT_EXPORTED` and the demo crashes at startup on Render. Added the standard `"./package.json": "./package.json"` entry — common pattern, no behavior change for code that already imports from the published subpaths.

## [2.0.0] — 2026-05-20

This is a breaking release. The four-tier system (`dbsc` / `webauthn` / `hmac` / `none`) is gone. In its place: two real tiers (`dbsc` / `bound`) plus `none`, with a Web Crypto polyfill that gives Firefox, Safari, and older Chromium the same protection against cookie theft that native DBSC delivers on Chromium 146+.

### Why this changed

The HMAC tier was theatre — any attacker who could exfiltrate cookies could also spoof User-Agent, breaking the signal-bundle binding. The WebAuthn tier as implemented bound once at registration and never re-verified per request, so cookie theft after binding still worked. Both made the tier table look richer than the protection actually was.

The bound polyfill replaces both with something honest: a non-extractable ECDSA P-256 key in IndexedDB, signing every refresh challenge. Activates silently ~3 seconds after login if native DBSC didn't fire. No biometric prompts, no manual buttons, no fallback chain to negotiate.

### Migration

If your code reads `tier` and gates routes:

- `tier === "dbsc"` checks keep working unchanged.
- `tier === "webauthn"` and `tier === "hmac"` checks should become `tier !== "none"` — that's the equivalent gate for "session is bound, just via the polyfill route."
- `tier === "none"` checks keep working unchanged.

If your code imports HMAC or WebAuthn helpers from `dbsc-toolkit`:

- `generateHmacToken`, `verifyHmacToken`, `collectSignals` — removed. No replacement; this tier never delivered what its name implied.
- `generateWebAuthnRegistration`, `verifyWebAuthnRegistration`, `generateWebAuthnAuthentication`, `verifyWebAuthnAuthentication` — removed from the library. If you were using these for application step-up flows, install `@simplewebauthn/server` directly — that's where the implementations came from.
- `negotiateTier`, `detectDbscSupport` — removed. The three-tier negotiation chain they served is gone.
- `dbsc-toolkit/client` no longer exports `registerWebAuthn`, `authenticateWebAuthn`, `collectClientSignals`, `detectClientTier`, `ClientTier`, `ClientSignals`. It now exports `initBoundDbsc()` and `stopBoundDbsc()`.

If your code reads the `Session.tier` field from storage directly, the TypeScript enum now narrows to `"dbsc" | "bound" | "none"`. Existing rows with `"webauthn"` or `"hmac"` will fail type checks until you migrate them. If you have persistent Redis/Postgres storage from v1, the cleanest path is to demote all sessions to `"none"` once and let them re-bind:

```sql
UPDATE dbsc_sessions SET tier = 'none' WHERE tier IN ('webauthn', 'hmac');
```

If your code subscribed to telemetry events:

- `FallbackTierEvent` was renamed `TierChangeEvent` and its `type` field is now `"tier_change"` instead of `"fallback_tier"`.

If your code mounted the demo's `/tier/webauthn/begin`, `/tier/webauthn/finish`, or `/tier/hmac` endpoints — those were demo-only routes, not part of the library. They no longer exist in the demo either. The demo now ships only the native DBSC routes plus the new bound-polyfill routes (`/dbsc-bound/state`, `/dbsc-bound/challenge`, `/dbsc-bound/registration`, `/dbsc-bound/refresh`), all mounted automatically by `app.use(dbsc(...))`.

### Added

- **`bound` tier and the Web Crypto polyfill.** New server endpoints under `/dbsc-bound/*` (configurable). New browser SDK at `dbsc-toolkit/client` exposing `initBoundDbsc(options?)`. The polyfill generates a non-extractable ECDSA P-256 key, stores it in IndexedDB, and signs refresh challenges silently. Defeats remote cookie theft on Firefox, Safari, and older Chromium without any biometric prompt.
- **`handleBoundRegistration`, `handleBoundRefresh`** core functions exported from `dbsc-toolkit`. For apps wiring the bound tier into a framework adapter we don't ship.
- **`verifyP256Signature`** core helper for verifying raw ECDSA P-256 signatures against a JWK. Used by both bound routes; exposed for adapters.
- **`TierChangeEvent`** telemetry event type, replacing `FallbackTierEvent`.
- **`docs/bound-polyfill.md`** — wire protocol for the new tier, where the key lives, full threat-coverage table.
- **8 new unit tests** under `src/core/bound/` covering registration, refresh, replay defense, signature tampering, timestamp window, and cross-session challenge rejection. Total suite is now 51 tests.

### Removed

- The `webauthn` and `hmac` tiers. `ProtectionTier` narrowed to `"dbsc" | "bound" | "none"`.
- `src/core/fallback/` directory: `hmac.ts`, `webauthn.ts`, `negotiate.ts` and the `hmac.test.ts`. Exports `generateHmacToken`, `verifyHmacToken`, `collectSignals`, `generateWebAuthnRegistration`, `verifyWebAuthnRegistration`, `generateWebAuthnAuthentication`, `verifyWebAuthnAuthentication`, `negotiateTier`, `detectDbscSupport` are gone from `dbsc-toolkit`.
- `src/client/{detect,webauthn,signals}.ts` and exports `registerWebAuthn`, `authenticateWebAuthn`, `collectClientSignals`, `detectClientTier`, `ClientTier`, `ClientSignals`.
- Hono context aliases `c.get("dbscSessionId")`, `c.get("dbscTier")`, `c.get("dbscSkipped")` (deprecated in 1.3.x). Use `c.get("dbsc")` and read `.sessionId`, `.tier`, `.skipped` from the unified object.
- `docs/fallback-tiers.md` — the underlying concept is gone.
- The `/tier/webauthn/begin`, `/tier/webauthn/finish`, `/tier/hmac` endpoints from the demo, along with `promoteTier`, `verifyHmacBinding`, the WebAuthn ceremony state maps, and the related UI buttons. The demo now activates the bound polyfill automatically; no buttons to click.
- `@simplewebauthn/server` and `@simplewebauthn/browser` peer dependencies. Direct deps are now `jose` only.

### Changed

- **All four framework adapters** (Express, Fastify, Hono, Next.js) now mount the bound-polyfill routes automatically alongside the native DBSC routes. Configurable via `boundStatePath`, `boundChallengePath`, `boundRegistrationPath`, `boundRefreshPath`.
- **Per-request freshness check** in every adapter now applies to both `"dbsc"` and `"bound"` tiers (previously only checked `"dbsc"`).
- **README, HOW-IT-WORKS.md, SECURITY.md, docs/README.md, PROJECT-MAP.md** — all rewritten to reflect the two-tier model. The cross-browser table now shows `dbsc` on Chromium and `bound` everywhere else, instead of `none` everywhere outside Chromium.
- **Demo (`examples/express`)** — fully refactored to v2. The fallback-tier UI section was replaced with a single explanatory paragraph; the bound SDK is mounted via a static file route at `/dbsc-client/*`. The post-login status indicator now reads "Session bound (tier: dbsc)" or "Session bound (tier: bound)" depending on which path activated. Demo pinned to `dbsc-toolkit@^2.0.0`.

### Notes

51 tests pass. The 1.x → 2.0 path is genuinely simpler — most users will find their existing `tier !== "none"` gates Just Work, and the routes that gated on `"dbsc"` continue to gate on `"dbsc"` with no change.

---

## [1.5.0] — 2026-05-18

### Added

- **`HOW-IT-WORKS.md`** — single-page walk-through covering the threat model, on-the-wire protocol with full HTTP timeline, where the library fits in your app, tier semantics, storage behavior, cross-browser story, and FAQ. Linked prominently from the README for first-time readers. ~400 lines, no theory — concrete enough that a developer who's never touched DBSC can read it once and integrate confidently.
- **Production readiness section** in README. Honest per-area status table (core protocol, each adapter, each storage, fallback tiers, audit status, spec stability) with confidence levels and a "should you use this in production" answer with three explicit conditions.

### Changed

- **Browser + platform support description.** The library has always worked on any Chromium 146+ browser (Chrome, Edge, Brave, Opera, Arc, Vivaldi) across Windows (TPM 2.0), macOS Apple Silicon (Secure Enclave on M1/M2/M3/M4+), and Android (Keystore). Previous docs and the package description over-narrowed this to "Chrome 147+" and "TPM." Swept all user-facing copy to reflect actual Chromium-wide / multi-platform support. Verification claims still cite Chrome 147 on Windows TPM because that's the configuration that was actually tested end-to-end.
- **README restructured** so first-time readers hit the pitch → pointer to HOW-IT-WORKS.md → live demo → install in that order. Previously the demo banner buried the conceptual explanation.
- **Hono adapter docs** now consistently show the unified `c.get("dbsc")` shape. The 1.3.x split keys (`c.get("dbscTier")` etc.) are still functional in 1.x but flagged deprecated in the API reference, the README tier table, and the adapter guide. Removal target: 2.0.0.
- **Express adapter doc (`docs/adapters.md`)** updated to reflect 1.4.0 removals. The example object no longer lists `requireBound()` (which was removed in 1.4.0) and now includes the `skipped` field. New code sample shows `bindSession()` use in a login route.

### Fixed

- **Doc / code drift.** Adapter type examples in `docs/adapters.md` were stale relative to 1.4.0 — they still referenced `requireBound()` and listed Hono context vars without deprecation. Copy-pasting from these would produce TypeScript errors. Now matches the code.
- **README tier table** pointed Hono users at `c.get("dbscTier")` without noting it's a deprecated alias. Now shows `c.get("dbsc").tier` with an inline migration note for 1.3.x users.
- **Next.js TTL constant naming.** `DEFAULT_BOUND_TTL` and `DEFAULT_REG_TTL` were declared in seconds while Express, Fastify, and Hono use milliseconds. The Next.js code worked because every usage multiplied by 1000, but the inconsistency made diff-reading across adapters confusing. Renamed to `DEFAULT_BOUND_TTL_MS` / `DEFAULT_REG_TTL_MS` in milliseconds. No runtime behavior change.
- **Fastify `revoke` signature.** Was declared as `revoke(): Promise<void>` (method syntax) while Express, Hono, and Next.js use `revoke: () => Promise<void>` (arrow property). Both behave identically at runtime, but the inconsistency made the Fastify declaration look different in TypeScript autocomplete. Aligned all four to arrow property.

### Notes

No breaking changes. No new dependencies. All 48 existing tests pass unchanged. The version bump is minor because of the visible README restructure and new HOW-IT-WORKS.md — both add user-facing surface area, even though no API changed.

---

## [1.4.0] — 2026-05-18

### Added

- **`bindSession()` helper per adapter** — Express, Fastify, Hono, Next.js. Before 1.4.0, wiring DBSC into a login route meant writing about 25 lines by hand: create the session row, issue a challenge, build the registration header, set both the new and legacy header names, set the two short-lived cookies Chrome needs (`__Host-dbsc-reg`, `__Host-dbsc-challenge`). All of that collapses to one call:

  ```js
  await bindSession(res, sessionId, storage, { userId: user.id });
  ```

  The helper is idempotent for an existing session id — if the row is already there it preserves your `userId` and `expiresAt` rather than clobbering them, so re-binding mid-session is safe.

- **`autoBind` option on `DbscOptions`** for transparent migration. Provide an `autoBind(req)` callback that returns `{ sessionId, userId }` or `null`. On every request that doesn't already have the bound cookie, the middleware calls it. If you return an id, the response gets the registration header and the two cookies, and Chrome triggers `/dbsc/registration` on its next page load. Zero changes to your existing login route. Once binding is in flight (`__Host-dbsc-reg` present), the callback is skipped on subsequent requests so it doesn't fire on every hit.

- **New documentation: `docs/integrating-existing-auth.md`.** The integration story the docs were missing — how to add DBSC to a site that already has its own session cookie and login route without touching the session store or rewriting login. Covers the two-cookie picture, both adoption patterns (explicit `bindSession` vs. `autoBind`), a per-route policy table (Reddit-style), the realistic rollout timeline, what happens for non-Chrome users, and how to tear down both layers on logout.

### Changed

- **Hono adapter session shape unified with Express/Fastify.** Read everything as `c.get("dbsc")` — a single object with `{ sessionId, tier, skipped, revoke }`. The previous three context-variable keys (`dbscSessionId`, `dbscTier`, `dbscSkipped`) still resolve in 1.x and are marked `@deprecated`. They'll be removed in 2.0.0.

- **Fastify and Hono now honor `registrationCookieTtl`.** Before 1.4.0 both adapters declared the option but quietly ignored it. The Fastify and Hono registration cookies were always set to whatever the helper code happened to pass. They now read the option you set on `dbsc(...)` and apply it to the `__Host-dbsc-reg` cookie's `max-age`.

- **`getDbscSession()` (Next.js) returns `revoke()` and accepts an optional response.** Pass `{ res: NextResponse }` if you want `revoke()` to clear the bound cookie for you. Otherwise it only deletes the server-side session and bound key, and you handle the cookie. Aligns Next with the other three adapters.

- All four adapters now swap cookie names (`__Host-dbsc-*` vs `dbsc-*`) based on the `secure` option, the way Express already did. This makes `secure: false` work on plain-HTTP localhost without Hono/Fastify rejecting `__Host-` cookies on the missing Secure flag.

### Removed

- **`fallback` option removed from `DbscOptions`.** It was declared in the interface but no adapter ever wired it up — `fallback` defaulted to `"webauthn"` in Express and was then thrown away. Real fallback negotiation lives in `negotiateTier()` and is a separate concern from session binding. The option was a no-op at runtime, so removing it changes no behavior. TypeScript users who passed `fallback: "..."` will get an unknown-property error and should just delete the line.

- **`requireBound()` removed from Express `DbscLocals`.** It only existed on Express, not on the other three adapters, and the one-liner it replaced is the same length:

  ```js
  if (res.locals.dbsc.tier !== "dbsc") return res.status(401).end();
  ```

  Adding consistency across adapters meant either porting it to three more places or dropping it. Dropping it kept the surface smaller. Replace with the tier-check pattern shown in `docs/integrating-existing-auth.md`.

### Documentation

- `docs/api-reference.md` brought current with the 1.3.0 + 1.4.0 surface: `parseSessionSkippedHeader`, `SKIPPED_HEADER`, `LEGACY_SKIPPED_HEADER`, `SkippedEntry`, `SkippedReason`, the `;id?` second arg to `buildChallengeHeader`, the `skipped` field on every adapter's session object, `bindSession` per adapter, `autoBind` on `DbscOptions`. The dead `fallback` option is gone from the docs too.

- `docs/getting-started.md` shrunk from ~80 lines of `server.js` to ~25, using `bindSession()`. Now also calls out `app.set("trust proxy", true)` — it was missing from getting-started and is known to silently break Render/Cloudflare/nginx deploys because `req.protocol` returns `http` and the spec § 8.9 scheme check fails.

- README quick-start collapsed to use `bindSession()`. New subsection links to the integration guide.

## [1.3.0] — 2026-05-18

### Added

- **`Secure-Session-Skipped` request header parsing.** Spec § 9.5 defines this header as Chrome's way of telling the server "I sent this request without the bound credential, here's why." Three reasons are defined: `unreachable`, `server_error`, `quota_exceeded`. The library now parses the structured-fields list and exposes the entries to userland on every request — `res.locals.dbsc.skipped` on Express, `req.dbsc.skipped` on Fastify, `c.get("dbscSkipped")` on Hono, `getDbscSession(req, ...).skipped` on Next.js. New exports: `parseSessionSkippedHeader`, `SKIPPED_HEADER`, `LEGACY_SKIPPED_HEADER`, types `SkippedEntry` and `SkippedReason`.

  This is read-only telemetry from the browser — your server can't override Chrome's quota — but you can react to it. The README has a worked example showing how to step down to a fallback tier when `quota_exceeded` shows up. Useful for diagnosing why a session degraded mid-flight without having to guess.

### Documentation

- README: live demo URL moved from Railway to <https://dbsc-toolkit.onrender.com>, and the local-testing section now warns about the reverse-proxy / `trust proxy` requirement.
- `docs/deployment.md`: Render moved from "Untested" to verified, and a dedicated **Reverse proxy gotcha** section explains why trust-proxy is required on Render, Fly, Railway, Cloudflare, nginx, etc. — without it, `req.protocol` returns `http` and Chrome silently terminates the DBSC session on the spec § 8.9 scheme check.
- `docs/troubleshooting.md`: rewritten "Chrome registers but never refreshes" entry with the corrected registration response shape (no `Max-Age` in `attributes`, `scope.origin` populated, `scope_specification: []`), added the `;id="..."` requirement on `Secure-Session-Challenge` per § 8.7 step 6, and added a new "Sec-Session-Skipped: quota_exceeded" section explaining what to do when Chrome's anti-abuse throttle trips during dev testing.

## [1.2.4] — 2026-05-17

### Fixed

- **`Secure-Session-Challenge` response header now includes the `;id="<sessionId>"` parameter required by the spec.** § 8.7 of the DBSC draft says the header is a Structured Fields list where each entry is an sf-string plus an optional `id` parameter, and that an entry without `id` is silently skipped by step 6 of the cache-challenge algorithm. The library was sending just `"<jti>"` with no parameter, so Chrome accepted the 403, parsed the header, dropped the challenge because no session was associated with it, and never sent the signed proof. From the outside it looked like Chrome ignored the challenge — what actually happened is the challenge never got cached against the session.

  With `;id="<sessionId>"` appended on all four adapters, Chrome caches the challenge against the right session, signs it with the TPM key on the retry, and the refresh round-trip completes.

- `buildChallengeHeader(jti, sessionId?)` now takes an optional second argument. Existing callers that pass only the jti still compile — they just produce a header Chrome will ignore.

### Demo

- `examples/express/src/server.js` now calls `app.set("trust proxy", true)`. Without it, Express returns `req.protocol === "http"` behind Render/Cloudflare even when the client connected over HTTPS, so the registration response went out with `scope.origin = "http://..."`. The DBSC spec same-site / scheme checks in § 8.9 step 9 reject that, terminating the session silently before refresh can ever fire.

This and the 1.2.3 fix together close the chain that made the Render-deployed demo silently fail: 1.2.3 fixed the response body shape so Chrome stored the session and tried to refresh it, 1.2.4 fixes the challenge header so the refresh actually completes instead of dying on the 403.

## [1.2.3] — 2026-05-17

### Fixed

- **Registration response body now matches the Chrome 147 / W3C DBSC spec shape, so Chrome actually stores the session config.** Two divergences from the canonical example were enough for Chrome to silently terminate the session at registration time without surfacing any error: the `credentials[].attributes` string included a `Max-Age=…` token that isn't in the spec's cookie-matching set (spec § 8.6 limits the match to Domain, Path, Secure, HttpOnly, SameSite), and `scope` was missing the `origin` field that both the W3C example and Chrome's own docs always include. With Max-Age stripped from the attributes string and `scope.origin` populated from the request, Chrome stores the JSON session instruction and automatically initiates `/dbsc/refresh` when the bound cookie expires.

- The Set-Cookie header is unchanged; `Max-Age` still controls cookie lifetime on the wire. It just no longer leaks into the JSON match-set where the spec says it doesn't belong.

- `scope.scope_specification: []` added alongside the new `origin` field to match the canonical shape from § 9.6 exactly. An empty array is spec-valid and avoids any future ambiguity.

This was the actual root cause behind the symptom reported against 1.2.2: registration responded 200 with the bound cookie set, but no `/dbsc/refresh` ever fired because Chrome had silently dropped the session before storing it. The 1.2.2 SameSite-casing fix was real and necessary, but it was masking this second wire-format bug.

### Tests

- New `src/express/response-shape.test.ts` boots a real Express server, runs registration end-to-end, and asserts the response body has `scope.origin`, has `scope.scope_specification`, and that `credentials[0].attributes` contains exactly Path/Secure/HttpOnly/SameSite — never Max-Age or Expires. Same assertion for the Set-Cookie SameSite casing to lock the 1.2.2 fix in place.

## [1.2.2] — 2026-05-17

### Fixed

- **Express adapter: `SameSite` casing mismatch caused silent session termination.** The custom cookie serializer wrote `SameSite=lax` (lowercase) while the JSON session config declared `SameSite=Lax` (capital). Chrome compares the two strictly and terminates the DBSC session when they don't match, which is why registration appeared to succeed but no refresh request ever arrived. Fastify, Hono, and Next.js were not affected because they delegate to framework cookie helpers that emit `SameSite=Lax` already.

- Same casing fix applied to the unused `buildSessionIdCookie` helper in `core/protocol/headers.ts` for consistency.

This was the root cause of the cookie-theft test reported against 1.2.0/1.2.1: the freshness check in 1.2.1 was correct, but because Chrome was silently terminating the session at registration time, no refresh ever happened on either device, so the demotion path never engaged. With the casing fixed, the 1.2.1 freshness check finally does what the changelog says.

## [1.2.1] — 2026-05-17

### Security

This release closes a class of cookie-replay issues uncovered during a manual cookie-theft test on the demo.

- **Tier demotion on stale bound cookie.** Adapters now compare `session.lastRefreshAt + boundCookieTtl` against the current time before returning `tier: "dbsc"`. If the bound cookie's window has elapsed without a successful refresh, the request sees `tier: "none"`. A stolen `__Host-dbsc-session` value pasted onto a second device gets one bound-cookie TTL of access (same window Chrome itself enforces) and then automatically degrades — because the attacker has no TPM key, refresh can never succeed, so the freshness check stays false forever. Previously the stored `tier` only flipped on registration, so a stolen cookie inherited the victim's tier permanently.

- **Failed refresh demotes the stored tier.** When `verifyDbscJws` rejects a refresh with `SIGNATURE_INVALID`, the session's stored tier is now set to `"none"` before the error is re-thrown. The next read of the session from any route or any adapter sees the demotion. This is what gives the `session_stolen` telemetry event teeth — observability used to log the theft but the session state stayed `"dbsc"`.

- **Re-registration blocked.** A second registration attempt against a session that already has a bound key throws `SESSION_ALREADY_REGISTERED` (new error code). Previously the second `setBoundKey` would silently overwrite the first, enabling a takeover if an attacker could replay `__Host-dbsc-reg` + `__Host-dbsc-challenge` cookies during the registration window.

- **Algorithm-confusion check at registration.** `parseRegistrationJws` now calls `detectAlgorithm(jwk)` and rejects with `UNKNOWN_ALGORITHM` if the JWS header's `alg` doesn't match the JWK's shape (e.g. `alg=RS256` claimed against an EC P-256 key).

- **Successful refresh restores tier to `"dbsc"`.** Paired with the demotion fix above, so a legitimate refresh after a transient failure brings the session back. Previously refresh only updated `lastRefreshAt` and never touched `tier`.

### Demo

- The `/login` route no longer echoes the session id back in the response body. That id was readable from JavaScript, defeating the point of `HttpOnly`. Login response is now `{ ok: true }`.

### Behavior change to be aware of

Application code that hard-checks `tier === "dbsc"` will start seeing `"none"` for the brief window after the bound cookie expires and before Chrome's refresh completes. For most apps this is invisible — Chrome's auto-refresh happens before the next user-driven request — but apps that poll an endpoint faster than the bound TTL may see flips. The fix is to treat a transient `"none"` as "wait for refresh, don't log out the user." See `docs/security/best-practices.md` for the recommended pattern.

### Fixed (type-level)

- `ParsedDbscJws.jwk` is now required (`JsonWebKey`) instead of optional. The field was always populated by `parseRegistrationJws`; the optional marker was a type error.

## [1.2.0] — 2026-05-17

### Notice

Version 1.1.0 introduced a `resolveSessionId` adapter option to let consumers wire identity from their own app session cookie. That release was rolled back from the main branch because the cookie-separation pattern it encouraged needed more thinking through before being baked into the public API. The npm tarball for 1.1.0 stays published (npm versions are immutable) but the source tree on `main` is the 1.0.2 codebase plus this notice.

Upgrading from 1.1.0 to 1.2.0 removes the `resolveSessionId` option. If you depend on it, pin to `dbsc-toolkit@1.1.0` until a successor API ships.

## [1.0.2] — 2026-05-17

### Fixed

- Fastify, Hono, and Next.js adapters now match the Express adapter on the Chrome 147 wire format. They return 200 with the JSON session config on registration and refresh success (instead of 204), 403 on refresh missing proof (instead of 401), and read the session id from the `Sec-Secure-Session-Id` header during refresh (instead of relying on the bound cookie, which is gone by then). Without these, Chrome accepted registration but silently terminated the session on the first refresh.

### Changed

- Bumped core dependencies to their current majors: `jose` 6, `@simplewebauthn/server` 13, plus matching dev dependency updates for `vitest` 4, `typescript` 6, `rimraf` 6.
- Peer dependency ranges raised: `fastify >=5`, `express >=5`, `@fastify/cookie >=11`, `next >=15`. Consumers on older majors should pin to `dbsc-toolkit@1.0.1`.
- CI now uses `npm ci` instead of `npm install` so installs are deterministic against the lockfile.
- GitHub Actions runners updated to `actions/checkout@v6`, `actions/setup-node@v6`, `github/codeql-action@v4`.
- Dependabot configured for weekly minor/patch updates on npm and GitHub Actions, with major bumps held back for manual review.

## [1.0.1] — 2026-05-16

First public release.

### Highlights

- Single npm package with subpath exports for each adapter and storage backend. Install once, pick a framework and a storage at import time.
- Adapters shipped: Express, Fastify, Hono, Next.js (App Router middleware + handler).
- Storage adapters shipped: in-memory (dev/test), Redis (`ioredis`), PostgreSQL (`pg`).
- Browser SDK for the WebAuthn and HMAC fallback paths.
- Verified end-to-end against Chrome 147 on Windows with a real TPM. Bound cookie issuance, registration, automatic refresh, tier negotiation, and stolen-cookie detection all working.

### Protocol coverage

- Registration: ES256/RS256 JWS verification, single-use challenge JTI, JSON session config response body required by Chrome 147.
- Refresh: 403 + `Secure-Session-Challenge` for missing proof, session ID read from the `Sec-Secure-Session-Id` header, JWS-signed challenge verified against the bound JWK.
- Header constants exported under both the current `Secure-Session-*` names and the legacy `Sec-Session-*` aliases. The library reads both inbound and writes both outbound for cross-version compatibility.

### Fallback tiers

- Tier negotiation per session: `dbsc` → `webauthn` → `hmac` → `none`. Tier is exposed on every request so applications can apply per-tier authorization policies.

### Telemetry

- Typed events: `registration`, `refresh`, `verification_failure`, `session_stolen`, `fallback_tier`. No logger dependency — wire into any observability stack via the `onEvent` callback.

### Documentation

- Twelve docs under `docs/` covering getting started, API reference, adapters (with a custom-adapter walkthrough for raw `http`, Bun, Deno), storage (with custom storage adapter), protocol, fallback tiers, telemetry, security best practices, threat model, deployment, and troubleshooting.

### Peer dependencies

All framework and database integrations are optional peer dependencies. A consumer using only Express + in-memory storage installs `dbsc-toolkit` plus `express` and nothing else.
