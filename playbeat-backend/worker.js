
// Cloudflare Worker — Playbeat Admin API (playbeat.playbeat.digital custom route: api.playbeat.digital)
// Secrets via `wrangler secret put ...`. NEVER in code or frontend.
//
// DATA SOURCES (all live, no demo data):
//   PLAYBEAT_DB    D1 "playbeat-crm"        — CRM staff users, CRM orders (Order/User tables)
//   STOREFRONT_KV  KV "playbeat-digital-kv" — storefront orders (pb:orders:v1), published
//                                             catalog (pb:catalog:v1: digitalProducts,
//                                             businessServices, serviceInquiries, ...)
//
// AUTH:
//   Secrets: ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_TOKEN_SECRET
//   POST /api/auth/login {username,password} -> {ok:true, token, expiresIn}
//   All other /api/* require `Authorization: Bearer <token>` (12h expiry) except
//   /api/health, /api/auth/login, /api/payments/webhook (provider-called).

const SESSION_TTL_SECONDS = 12 * 60 * 60

const ALLOWED_ORIGINS = new Set([
  'https://meta.playbeat.digital',
  'https://playbeat-frontend-meta.pages.dev',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
])

const loginFails = new Map() // ip -> { count, until }
const FAIL_LIMIT = 10
const FAIL_WINDOW_MS = 15 * 60 * 1000

const PAID_RE = /paid|completed|verified|delivered|settled/i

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

/* ---------------- data helpers ---------------- */

async function kvJson(env, key) {
  const raw = await env.STOREFRONT_KV.get(key)
  return raw ? JSON.parse(raw) : null
}

function itemsSummary(items) {
  if (!items) return ''
  try {
    const arr = typeof items === 'string' ? JSON.parse(items) : items
    if (!Array.isArray(arr) || arr.length === 0) return ''
    return arr
      .map((it) => {
        const name = it.name || it.sku || it.productName || '?'
        const qty = it.qty || it.quantity || 1
        return qty > 1 ? `${name} ×${qty}` : String(name)
      })
      .join(', ')
  } catch {
    return ''
  }
}

async function storefrontOrders(env) {
  const blob = await kvJson(env, 'pb:orders:v1')
  return (blob && Array.isArray(blob.orders)) ? blob.orders : []
}

async function storefrontCatalog(env) {
  const blob = await kvJson(env, 'pb:catalog:v1') || {}
  return {
    digitalProducts: Array.isArray(blob.digitalProducts) ? blob.digitalProducts : [],
    businessServices: Array.isArray(blob.businessServices) ? blob.businessServices : [],
    liveTvChannels: Array.isArray(blob.liveTvChannels) ? blob.liveTvChannels : [],
    liveTvPlans: Array.isArray(blob.liveTvPlans) ? blob.liveTvPlans : [],
    serviceInquiries: Array.isArray(blob.serviceInquiries) ? blob.serviceInquiries : [],
    lastPublishedSyncAt: blob.lastPublishedSyncAt || null,
  }
}

function mapStorefrontOrder(o) {
  const items = itemsSummary(o.items)
  const keys = Array.isArray(o.issuedKeys) ? o.issuedKeys.length : 0
  return {
    orderNumber: o.orderId || '',
    customerEmail: o.customerEmail || '',
    customerMobile: o.customerMobile || '',
    currency: 'PKR',
    total: typeof o.totalPkr === 'number' ? o.totalPkr : 0,
    totalUsd: o.totalUsd ?? null,
    paymentStatus: o.status || '',
    statusDetail: o.statusDetail || '',
    paymentMethod: o.manualChannel ? `manual · ${o.manualChannel}` : (o.paymentRail || ''),
    manualReference: o.manualReference || '',
    itemsSummary: items,
    keysIssued: keys,
    source: 'storefront',
    createdAt: o.createdAt || '',
    updatedAt: o.updatedAt || '',
  }
}

function mapCrmOrder(o) {
  return {
    orderNumber: o.orderNumber || '',
    customerName: o.customerName || '',
    customerEmail: o.customerEmail || '',
    currency: o.currency || 'PKR',
    total: typeof o.total === 'number' ? o.total : 0,
    subtotal: o.subtotal ?? null,
    discount: o.discount ?? null,
    tax: o.tax ?? null,
    paymentStatus: o.paymentStatus || '',
    fulfillmentStatus: o.fulfillmentStatus || '',
    paymentMethod: o.paymentMethod || '',
    itemsSummary: itemsSummary(o.items),
    source: 'crm · ' + (o.source || ''),
    createdAt: o.createdAt || '',
    updatedAt: o.updatedAt || '',
  }
}

function mapCatalogProduct(p) {
  return {
    sku: p.sku || '',
    name: p.name || '',
    category: p.category || '',
    platform: p.platform || '',
    region: p.region || '',
    price: typeof p.pricePkr === 'number' ? p.pricePkr : 0,
    currency: 'PKR',
    priceUsd: p.priceUsd ?? null,
    originalPriceUsd: p.originalPriceUsd ?? null,
    discountPercent: p.discountPercent ?? null,
    stock: typeof p.stockCount === 'number' ? p.stockCount : 0,
    stockStatus: p.stockStatus || '',
    deliveryType: p.deliveryType || '',
    productUrl: p.productUrl || '',
  }
}

function sumBy(rows, field) {
  return rows.reduce((s, r) => s + (typeof r[field] === 'number' ? r[field] : 0), 0)
}

/* ---------------- Google access tokens ----------------
 * Preferred: OAuth refresh token (GOOGLE_OAUTH_* secrets, works for GA4 + AdSense).
 * Fallback: service account JWT (GA4 only). */

let googleTokenCache = null // { token, exp }
let ga4TokenCache = null // { token, exp } — service-account path

async function oauthAccessToken(env) {
  if (googleTokenCache && googleTokenCache.exp - 60 > Math.floor(Date.now() / 1000)) return googleTokenCache.token
  if (!env.GOOGLE_OAUTH_REFRESH_TOKEN || !env.GOOGLE_OAUTH_CLIENT_ID || !env.GOOGLE_OAUTH_CLIENT_SECRET) return null
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.GOOGLE_OAUTH_CLIENT_ID,
      client_secret: env.GOOGLE_OAUTH_CLIENT_SECRET,
      refresh_token: env.GOOGLE_OAUTH_REFRESH_TOKEN,
      grant_type: 'refresh_token',
    }),
  })
  const tok = await res.json()
  if (!tok.access_token) throw new Error('Google refresh-token exchange failed: ' + (tok.error_description || tok.error || 'unknown'))
  googleTokenCache = { token: tok.access_token, exp: Math.floor(Date.now() / 1000) + (tok.expires_in || 3600) }
  return tok.access_token
}

/* ---------------- GA4 (Data API) ---------------- */

function pemToDer(pem) {
  const b64 = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '')
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return bytes
}

async function ga4AccessToken(env) {
  if (ga4Cache && ga4Cache.exp - 60 > Math.floor(Date.now() / 1000)) return ga4Cache.token
  if (!env.GOOGLE_SERVICE_ACCOUNT_JSON || !env.GA4_PROPERTY_ID) return null
  let sa
  try {
    sa = JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON)
  } catch {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_JSON is not valid JSON')
  }
  const now = Math.floor(Date.now() / 1000)
  const header = b64url(strBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT' })))
  const payload = b64url(strBytes(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/analytics.readonly',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  })))
  const key = await crypto.subtle.importKey('pkcs8', pemToDer(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
  const sig = b64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, strBytes(`${header}.${payload}`))))
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${header}.${payload}.${sig}` }),
  })
  const tok = await res.json()
  if (!tok.access_token) throw new Error('Google token exchange failed: ' + (tok.error_description || tok.error || 'unknown'))
  ga4Cache = { token: tok.access_token, exp: now + (tok.expires_in || 3600) }
  return tok.access_token
}

async function ga4Summary(env) {
  const propertyId = (env.GA4_PROPERTY_ID || '').trim()
  if (!propertyId) {
    return {
      connected: false,
      reason: 'GA4 property not set yet (GA4_PROPERTY_ID). It is discovered automatically after the one-time Google OAuth consent.',
      users: null, sessions: null, pageviews: null, topPages: [],
    }
  }
  const token = (await oauthAccessToken(env)) || (env.GOOGLE_SERVICE_ACCOUNT_JSON ? await ga4AccessToken(env) : null)
  if (!token) {
    return {
      connected: false,
      reason: 'No Google credentials on the worker: complete the one-time OAuth consent (sets GOOGLE_OAUTH_REFRESH_TOKEN) or provide GOOGLE_SERVICE_ACCOUNT_JSON.',
      users: null, sessions: null, pageviews: null, topPages: [],
    }
  }
  const end = new Date().toISOString().slice(0, 10)
  const start = new Date(Date.now() - 28 * 864e5).toISOString().slice(0, 10)
  const run = async (body) => {
    const res = await fetch(`https://analyticsdata.googleapis.com/v1beta/properties/${propertyId}:runReport`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    const j = await res.json()
    if (j.error) throw new Error(`GA4 API: ${j.error.message || res.status}`)
    return j
  }
  const totals = await run({
    dateRanges: [{ startDate: start, endDate: end }],
    metrics: [{ name: 'activeUsers' }, { name: 'sessions' }, { name: 'screenPageViews' }],
  })
  const row = totals.rows && totals.rows[0]
  const metric = (i) => (row ? Number(row.metricValues[i].value) : 0)
  let topPages = []
  try {
    const pages = await run({
      dateRanges: [{ startDate: start, endDate: end }],
      dimensions: [{ name: 'pagePath' }],
      metrics: [{ name: 'screenPageViews' }],
      orderBys: [{ metric: { metricName: 'screenPageViews' }, desc: true }],
      limit: 5,
    })
    topPages = (pages.rows || []).map((r) => ({ path: r.dimensionValues[0].value, views: Number(r.metricValues[0].value) }))
  } catch { /* top pages optional */ }
  return {
    connected: true,
    property: `properties/${propertyId}`,
    range: `${start} → ${end}`,
    users: metric(0),
    sessions: metric(1),
    pageviews: metric(2),
    topPages,
  }
}

/* ---------------- worker ---------------- */

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders(request) });
    if (url.pathname === '/api/health') return json(request, { ok:true, service:'playbeat-admin-api-worker', endpoints:['/api/auth/login','/api/overview','/api/orders','/api/products','/api/users','/api/inquiries','/api/analytics/summary','/api/adsense/summary','/api/meta/summary','/api/payments/webhook'] });
    if (url.pathname === '/api/auth/login' && request.method === 'POST') return handleLogin(request, env);
    if (url.pathname === '/api/payments/webhook' && request.method === 'POST') return json(request, { received:true, note:'Add signature verification with Worker secrets before marking orders paid.' });
    if (url.pathname.startsWith('/api/')) {
      const session = await verifyToken(request, env)
      if (!session) {
        const res = unauthorized(request)
        res.headers.set('WWW-Authenticate', 'Bearer realm="playbeat-admin-api"')
        return res
      }
    }

    try {
      if (url.pathname === '/api/overview') {
        const [sfOrders, cat, crmRes, crmUsersRes] = await Promise.all([
          storefrontOrders(env),
          storefrontCatalog(env),
          env.PLAYBEAT_DB.prepare('SELECT total, currency, paymentStatus FROM "Order"').all(),
          env.PLAYBEAT_DB.prepare('SELECT COUNT(*) AS n FROM "User"').first(),
        ])
        const crmOrders = crmRes.results || []
        const crmPaid = crmOrders.filter((o) => PAID_RE.test(o.paymentStatus || ''))
        const crmPending = crmOrders.filter((o) => !PAID_RE.test(o.paymentStatus || ''))
        const sfPaid = sfOrders.filter((o) => PAID_RE.test(o.status || ''))
        const sfPending = sfOrders.filter((o) => !PAID_RE.test(o.status || ''))
        const paidPkr = sumBy(crmPaid.filter((o) => (o.currency || '').toUpperCase() === 'PKR'), 'total')
        const paidUsd = sumBy(crmPaid.filter((o) => (o.currency || '').toUpperCase() === 'USD'), 'total') + sumBy(sfPaid, 'totalUsd')
        const pendingPkr = sumBy(crmPending.filter((o) => (o.currency || '').toUpperCase() === 'PKR'), 'total') + sumBy(sfOrders, 'totalPkr')
        const pendingUsd = sumBy(crmPending.filter((o) => (o.currency || '').toUpperCase() === 'USD'), 'total') + sumBy(sfPending, 'totalUsd')
        const products = cat.digitalProducts
        const inStock = products.filter((p) => p.stockCount > 5).length
        const lowStock = products.filter((p) => p.stockCount > 0 && p.stockCount <= 5).length
        const outOfStock = products.filter((p) => !p.stockCount).length
        return json(request, {
          totalRevenue: paidPkr,
          currency: 'PKR',
          paidRevenueUsd: Math.round(paidUsd * 100) / 100,
          pendingRevenuePkr: pendingPkr,
          pendingRevenueUsd: Math.round(pendingUsd * 100) / 100,
          totalOrders: sfOrders.length + crmOrders.length,
          storefrontOrders: sfOrders.length,
          crmOrders: crmOrders.length,
          paidOrders: crmPaid.length + sfPaid.length,
          pendingOrders: crmPending.length + sfPending.length,
          totalUsers: crmUsersRes ? (crmUsersRes.n || 0) : 0,
          totalProducts: products.length,
          catalogSections: {
            businessServices: cat.businessServices.length,
            liveTvChannels: cat.liveTvChannels.length,
            liveTvPlans: cat.liveTvPlans.length,
          },
          inStock, lowStock, outOfStock,
          source: 'live: playbeat-crm (D1) + storefront KV',
          lastUpdated: new Date().toISOString(),
        })
      }

      if (url.pathname === '/api/orders') {
        const [sfOrders, crmRes] = await Promise.all([
          storefrontOrders(env),
          env.PLAYBEAT_DB.prepare('SELECT orderNumber, customerName, customerEmail, items, subtotal, discount, tax, shipping, total, currency, paymentMethod, paymentStatus, fulfillmentStatus, source, createdAt, updatedAt FROM "Order" ORDER BY createdAt DESC LIMIT 500').all(),
        ])
        const rows = [
          ...sfOrders.map(mapStorefrontOrder),
          ...(crmRes.results || []).map(mapCrmOrder),
        ].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
        return json(request, rows)
      }

      if (url.pathname === '/api/products') {
        const cat = await storefrontCatalog(env)
        const limit = Math.min(Number(url.searchParams.get('limit')) || 400, 1000)
        const mapped = cat.digitalProducts.map(mapCatalogProduct)
        return json(request, {
          items: mapped.slice(0, limit),
          total: mapped.length,
          truncated: mapped.length > limit,
          note: mapped.length > limit ? `Showing ${limit} of ${mapped.length} catalog products (add ?limit= for more, max 1000).` : '',
          lastPublishedSyncAt: cat.lastPublishedSyncAt,
          sections: {
            businessServices: cat.businessServices.length,
            liveTvChannels: cat.liveTvChannels.length,
            liveTvPlans: cat.liveTvPlans.length,
          },
        })
      }

      if (url.pathname === '/api/users') {
        const res = await env.PLAYBEAT_DB.prepare('SELECT id, name, email, role, title, phone, active, availability, lastLogin, createdAt, updatedAt FROM "User" ORDER BY createdAt DESC LIMIT 500').all()
        return json(request, (res.results || []).map((u) => ({ ...u, active: !!u.active })))
      }

      if (url.pathname === '/api/inquiries') {
        const cat = await storefrontCatalog(env)
        return json(request, cat.serviceInquiries)
      }

      if (url.pathname === '/api/analytics/summary') {
        return json(request, await ga4Summary(env))
      }

      if (url.pathname === '/api/meta/summary') {
        if (!env.META_GRAPH_TOKEN) {
          return json(request, {
            connected: false,
            reason: 'No Meta token on the worker. Generate one with pages_show_list + pages_read_engagement + read_insights scopes (Graph API Explorer) — it is exchanged for a never-expiring page token on install.',
            page: null, followers: null, insights: null,
          })
        }
        const gh = { Authorization: `Bearer ${env.META_GRAPH_TOKEN}` }
        const pageRes = await fetch('https://graph.facebook.com/v21.0/me/accounts?fields=id,name,followers_count,fan_count,access_token&limit=5', { headers: gh })
        const pageJson = await pageRes.json()
        if (pageJson.error) throw new Error('Meta API: ' + (pageJson.error.message || pageRes.status))
        const page = (pageJson.data || [])[0]
        if (!page) {
          return json(request, { connected: false, reason: 'Token has no Facebook Pages. Re-generate it with the pages_show_list permission.', page: null, followers: null, insights: null })
        }
        const insights = {}
        for (const [key, metric] of [['views', 'page_views_total'], ['engagements', 'page_post_engagements'], ['follows', 'page_follows']]) {
          try {
            const insRes = await fetch(`https://graph.facebook.com/v21.0/${page.id}/insights?metric=${metric}&period=total_over_range&date_preset=last_28d`, { headers: gh })
            const insJson = await insRes.json()
            if (!insJson.error && insJson.data && insJson.data[0]) insights[key] = insJson.data[0].values.reduce((s, v) => s + (v.value || 0), 0)
          } catch { /* individual insight optional */ }
        }
        return json(request, {
          connected: true,
          page: { id: page.id, name: page.name },
          followers: page.followers_count ?? page.fan_count ?? null,
          insights: { ...insights, range: 'last 28 days' },
        })
      }

      if (url.pathname === '/api/adsense/summary') {
        const base = { publisherId: 'ca-pub-8299018145418498' }
        let token = null
        try {
          token = await oauthAccessToken(env)
        } catch (err) {
          return json(request, { ...base, connected: false, reason: err instanceof Error ? err.message : String(err), estimatedEarnings: null, impressions: null, clicks: null, ctr: null })
        }
        if (!token) {
          return json(request, {
            ...base,
            connected: false,
            reason: 'One-time Google OAuth consent not completed yet (needs adsense.readonly scope). No numbers are invented until then.',
            estimatedEarnings: null, impressions: null, clicks: null, ctr: null,
          })
        }
        const accRes = await fetch('https://adsense.googleapis.com/v2/accounts', { headers: { Authorization: `Bearer ${token}` } })
        const accJson = await accRes.json()
        if (accJson.error) throw new Error('AdSense API: ' + (accJson.error.message || accRes.status))
        const account = (accJson.accounts || [])[0]
        if (!account) {
          return json(request, { ...base, connected: false, reason: 'The signed-in Google account has no AdSense account linked. Sign in with the account that owns ca-pub-8299018145418498.', estimatedEarnings: null, impressions: null, clicks: null, ctr: null })
        }
        const repRes = await fetch(`https://adsense.googleapis.com/v2/${account.name}/reports?dateRange=LAST_28_DAYS&metrics=ESTIMATED_EARNINGS&metrics=PAGE_VIEWS&metrics=CLICKS&metrics=IMPRESSIONS`, { headers: { Authorization: `Bearer ${token}` } })
        const repJson = await repRes.json()
        if (repJson.error) throw new Error('AdSense report: ' + (repJson.error.message || repRes.status))
        const row = (repJson.rows || [])[0]
        const cell = (i) => (row && row.cells[i] ? Number(row.cells[i].value) : null)
        const impressions = cell(3)
        const clicks = cell(2)
        return json(request, {
          ...base,
          connected: true,
          account: account.name,
          accountName: account.displayName || '',
          currency: repJson.currencyCode || 'USD',
          range: 'LAST_28_DAYS',
          estimatedEarnings: cell(0),
          pageviews: cell(1),
          clicks,
          impressions,
          ctr: impressions && clicks !== null ? Math.round((clicks / impressions) * 10000) / 100 : null,
        })
      }

      if (url.pathname.startsWith('/api/')) return json(request, { ok:false, error:'API route not found: '+url.pathname, hint:'Check /api/health' }, 404);
    } catch (err) {
      return json(request, { ok: false, error: err instanceof Error ? err.message : String(err) }, 500)
    }

    return new Response('Playbeat Admin API Worker — use /api/health', { headers: corsHeaders(request) });
  }
}
