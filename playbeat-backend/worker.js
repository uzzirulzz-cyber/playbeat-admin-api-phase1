
// Cloudflare Worker version of Playbeat Admin API — deploy with `npx wrangler deploy`
// Secrets via `wrangler secret put STRIPE_SECRET_KEY` etc. NEVER in code or frontend.
//
// AUTH (Phase 1):
//   Secrets required: ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_TOKEN_SECRET
//   POST /api/auth/login {username,password} -> {ok:true, token, expiresIn}
//   All other /api/* routes require `Authorization: Bearer <token>` (12h expiry),
//   except /api/health (uptime checks) and /api/payments/webhook (called by
//   payment providers, not the browser — still needs signature verification).

const SESSION_TTL_SECONDS = 12 * 60 * 60

// Browser origins allowed to call this API. Non-browser clients (curl, servers) are unaffected by CORS.
const ALLOWED_ORIGINS = new Set([
  'https://meta.playbeat.digital',
  'https://playbeat-frontend-meta.pages.dev',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
])

// Best-effort login throttling (per isolate; a rough brake, not a hard limit).
const loginFails = new Map() // ip -> { count, until }
const FAIL_LIMIT = 10
const FAIL_WINDOW_MS = 15 * 60 * 1000

function corsHeaders(request) {
  const origin = request.headers.get('Origin')
  const headers = {
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Content-Type': 'application/json',
  }
  if (origin && ALLOWED_ORIGINS.has(origin)) headers['Access-Control-Allow-Origin'] = origin
  return headers
}

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const strBytes = (s) => new TextEncoder().encode(s)

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey('raw', strBytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, strBytes(message)))
}

async function sha256(s) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', strBytes(s)))
}

async function safeEqual(a, b) {
  const [da, db] = await Promise.all([sha256(a), sha256(b)])
  let diff = 0
  for (let i = 0; i < da.length; i++) diff |= da[i] ^ db[i]
  return diff === 0
}

function json(request, obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: corsHeaders(request) })
}

function unauthorized(request, message = 'Unauthorized. Sign in at POST /api/auth/login.') {
  return json(request, { ok: false, error: message }, 401)
}

async function verifyToken(request, env) {
  const header = request.headers.get('Authorization') || ''
  const match = /^Bearer\s+(.+)$/i.exec(header)
  if (!match || !env.ADMIN_TOKEN_SECRET) return null
  const [payloadB64, sigB64] = match[1].trim().split('.')
  if (!payloadB64 || !sigB64) return null
  let payload
  try {
    payload = JSON.parse(atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/')))
  } catch {
    return null
  }
  if (typeof payload.exp !== 'number' || payload.exp < Math.floor(Date.now() / 1000)) return null
  const expected = b64url(await hmac(env.ADMIN_TOKEN_SECRET, payloadB64))
  if (expected.length !== sigB64.length) return null
  if (!(await safeEqual(expected, sigB64))) return null
  return payload
}

async function handleLogin(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown'
  const entry = loginFails.get(ip)
  if (entry && entry.until > Date.now()) {
    const retry = Math.ceil((entry.until - Date.now()) / 1000)
    return json(request, { ok: false, error: `Too many failed attempts. Try again in ${retry}s.` }, 429)
  }

  let body
  try {
    body = await request.json()
  } catch {
    return json(request, { ok: false, error: 'Body must be JSON: {username, password}' }, 400)
  }
  const { username, password } = body || {}
  if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
    return json(request, { ok: false, error: 'username and password are required' }, 400)
  }

  if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.ADMIN_TOKEN_SECRET) {
    return json(request, { ok: false, error: 'Auth is not configured on the server (missing ADMIN_* secrets).' }, 500)
  }

  const userOk = await safeEqual(username, env.ADMIN_USERNAME)
  const passOk = await safeEqual(password, env.ADMIN_PASSWORD)
  if (!(userOk && passOk)) {
    const now = Date.now()
    const cur = loginFails.get(ip)
    const count = cur && cur.until > now ? cur.count + 1 : 1
    loginFails.set(ip, { count, until: now + FAIL_WINDOW_MS })
    return json(request, { ok: false, error: 'Invalid username or password.' }, 401)
  }

  loginFails.delete(ip)
  const now = Math.floor(Date.now() / 1000)
  const payloadB64 = b64url(strBytes(JSON.stringify({ sub: username, iat: now, exp: now + SESSION_TTL_SECONDS })))
  const sigB64 = b64url(await hmac(env.ADMIN_TOKEN_SECRET, payloadB64))
  return json(request, { ok: true, token: `${payloadB64}.${sigB64}`, tokenType: 'Bearer', expiresIn: SESSION_TTL_SECONDS })
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders(request) });
    if (url.pathname === '/api/health') return json(request, { ok:true, service:'playbeat-admin-api-worker', endpoints:['/api/auth/login','/api/overview','/api/orders','/api/products','/api/users','/api/analytics/summary','/api/adsense/summary','/api/payments/webhook'] });
    if (url.pathname === '/api/auth/login' && request.method === 'POST') return handleLogin(request, env);
    // Phase 1 Worker: read real data from R2 (PLAYBEAT_R2) or D1 (PLAYBEAT_DB) if bound, otherwise empty real shape.
    // Replace the stubs below with R2/D1 reads — do NOT return fake numbers.
    if (url.pathname === '/api/payments/webhook' && request.method === 'POST') return json(request, { received:true, note:'Add signature verification with Worker secrets before marking orders paid.' });
    if (url.pathname.startsWith('/api/')) {
      const session = await verifyToken(request, env)
      if (!session) {
        const res = unauthorized(request)
        res.headers.set('WWW-Authenticate', 'Bearer realm="playbeat-admin-api"')
        return res
      }
    }
    if (url.pathname === '/api/overview') return json(request, { totalRevenue:0, currency:'PKR', totalOrders:0, totalUsers:0, totalProducts:0, inStock:0, lowStock:0, outOfStock:0, paidOrders:0, pendingOrders:0, source:'worker — connect R2/D1 for real data', lastUpdated:new Date().toISOString() });
    if (url.pathname === '/api/orders') return json(request, []);
    if (url.pathname === '/api/products') return json(request, []);
    if (url.pathname === '/api/users') return json(request, []);
    if (url.pathname === '/api/analytics/summary') return json(request, { connected:false, reason:'GA4 not configured on server. Set GA4_PROPERTY_ID + service account in Worker secrets.', users:null, sessions:null, pageviews:null, topPages:[] });
    if (url.pathname === '/api/adsense/summary') return json(request, { connected:false, reason:'AdSense not configured on server.', estimatedEarnings:null, impressions:null, clicks:null, ctr:null });
    if (url.pathname.startsWith('/api/')) return json(request, { ok:false, error:'API route not found: '+url.pathname, hint:'Check /api/health' }, 404);
    return new Response('Playbeat Admin API Worker — use /api/health', { headers: corsHeaders(request) });
  }
}
