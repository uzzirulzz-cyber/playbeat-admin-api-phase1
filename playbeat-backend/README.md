# Playbeat Admin API — Phase 1 FIX for "connect it"

## Auth (live since version 6ca129dd)
- `POST /api/auth/login` with `{username, password}` → `{ok:true, token, expiresIn}` (12h session token, HMAC-SHA256 signed).
- All `/api/*` routes require `Authorization: Bearer <token>` except:
  - `/api/health` — public, for uptime checks
  - `/api/auth/login` — the login route itself
  - `/api/payments/webhook` — called by payment providers (still needs signature verification)
- Credentials + token secret are Worker secrets: `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `ADMIN_TOKEN_SECRET`.
  Change them any time: `npx wrangler secret put ADMIN_PASSWORD` (new secret deploys instantly, sessions re-sign on next login).
- `wrangler.toml` sets `workers_dev = false` — the API answers only on api.playbeat.digital.

## Why you got "connect it"
The dashboard was calling GET /api/overview etc, but no server was running those routes.
This backend creates ALL 7 endpoints the dashboard needs.

## Run locally (2 min)
```
npm install
npm start
# open http://localhost:8787/api/health — must show { ok: true }
```
In dashboard, set Backend URL to `http://localhost:8787` and click Test Connection.
If it still says disconnected, check: 1) server is running, 2) no trailing slash issue, 3) CORS error in browser console (F12).

## Real data
- data/products.json, orders.json, users.json start as [] — REAL empty, not fake.
- Add real rows via POST /api/products etc, or edit the JSON files on the server.
- Overview totals are computed from those files every request.

## Deploy to Cloudflare (api.playbeat.digital)
Option A — Worker (recommended for Phase 1):
```
npm i -g wrangler
npx wrangler login
npx wrangler deploy
# then in Cloudflare Dashboard > Workers > playbeat-admin-api > Custom Domains > Add api.playbeat.digital
```
Option B — Pages Functions: copy worker.js logic into functions/api/[[route]].js

## GA4 / AdSense / Payments
- NEVER put keys in frontend or chat.
- Set secrets on server only: `wrangler secret put STRIPE_SECRET_KEY` etc, or .env on VPS.
- Until GA4/AdSense are configured, those endpoints return { connected:false } so dashboard shows Not Connected, not fake earnings.
- Webhook: add signature verification in server.js before marking orders paid.

## Frontend fix
Dashboard now shows per-endpoint diagnostics:
- Backend down (fetch failed / CORS) vs Backend up but route 404 vs Connected
- Exact URL it tried, HTTP status, and what to do next.
