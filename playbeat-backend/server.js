
// Playbeat.digital Admin API — Phase 1 Real Only
// NO secrets in code. All secrets come from process.env on the server only.
// Run: npm install && npm start  -> http://localhost:8787
// Endpoints required by dashboard:
//  GET /api/overview, /api/orders, /api/products, /api/users,
//  GET /api/analytics/summary, /api/adsense/summary
//  POST /api/payments/webhook
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const app = express();
const PORT = process.env.PORT || 8787;

// CORS: allow your admin domain only in production. For Phase 1 local test, allow all.
const ALLOWED = (process.env.ALLOWED_ORIGINS || '*').split(',');
app.use(cors({ origin: (origin, cb) => {
  if (!origin || ALLOWED.includes('*') || ALLOWED.includes(origin)) return cb(null, true);
  return cb(new Error('CORS blocked for origin: ' + origin));
}}));
app.use(express.json({ limit: '1mb' }));

const dataDir = path.join(__dirname, 'data');
function readJson(name, fallback) {
  try { return JSON.parse(fs.readFileSync(path.join(dataDir, name), 'utf8')); }
  catch { return fallback; }
}
function writeJson(name, data) {
  fs.writeFileSync(path.join(dataDir, name), JSON.stringify(data, null, 2));
}

// Health — use this FIRST to test if backend is reachable at all
app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'playbeat-admin-api', version: '1.0.0', time: new Date().toISOString(), endpoints: ['/api/overview','/api/orders','/api/products','/api/users','/api/analytics/summary','/api/adsense/summary','/api/payments/webhook'] });
});

// Overview — ALWAYS computed from real files, never hardcoded numbers
app.get('/api/overview', (req, res) => {
  const products = readJson('products.json', []);
  const orders = readJson('orders.json', []);
  const users = readJson('users.json', []);
  const paid = orders.filter(o => o.status === 'paid' || o.status === 'Paid');
  const revenue = paid.reduce((s, o) => s + (Number(o.amount) || 0), 0);
  const inStock = products.filter(p => Number(p.stock) > 0).length;
  const lowStock = products.filter(p => Number(p.stock) > 0 && Number(p.stock) < 5).length;
  res.json({
    totalRevenue: revenue, currency: 'PKR',
    totalOrders: orders.length, totalUsers: users.length, totalProducts: products.length,
    inStock, lowStock, outOfStock: products.filter(p => Number(p.stock) === 0).length,
    paidOrders: paid.length, pendingOrders: orders.filter(o => o.status === 'pending').length,
    source: 'data/*.json on server', lastUpdated: new Date().toISOString()
  });
});

app.get('/api/orders', (req, res) => res.json(readJson('orders.json', [])));
app.get('/api/products', (req, res) => res.json(readJson('products.json', [])));
app.get('/api/users', (req, res) => res.json(readJson('users.json', [])));

app.post('/api/orders', (req, res) => {
  const orders = readJson('orders.json', []);
  const order = { id: 'ORD-' + Date.now(), status: 'pending', createdAt: new Date().toISOString(), ...req.body };
  orders.unshift(order); writeJson('orders.json', orders); res.status(201).json(order);
});
app.post('/api/products', (req, res) => {
  const products = readJson('products.json', []);
  const p = { id: 'PRD-' + Date.now(), stock: 0, createdAt: new Date().toISOString(), ...req.body };
  products.unshift(p); writeJson('products.json', products); res.status(201).json(p);
});
app.post('/api/users', (req, res) => {
  const users = readJson('users.json', []);
  const u = { id: 'USR-' + Date.now(), role: 'customer', status: 'active', createdAt: new Date().toISOString(), ...req.body };
  users.unshift(u); writeJson('users.json', users); res.status(201).json(u);
});

// Analytics & AdSense — REAL ONLY via server env, NOT fake numbers.
// If GA4 / AdSense are not configured on server, return { connected:false, ... } so dashboard shows Not Connected, not fake earnings.
app.get('/api/analytics/summary', async (req, res) => {
  if (!process.env.GA4_PROPERTY_ID || !process.env.GOOGLE_SERVICE_ACCOUNT_JSON) {
    return res.json({ connected: false, reason: 'GA4 not configured on server. Set GA4_PROPERTY_ID + GOOGLE_SERVICE_ACCOUNT_JSON in server env only.', users: null, sessions: null, pageviews: null, topPages: [] });
  }
  // TODO Phase 2: call GA4 Data API here with service account. Do NOT call from frontend.
  return res.json({ connected: false, reason: 'GA4 credentials present but GA4 Data API call not implemented yet — add it in server.js', users: null, sessions: null, pageviews: null, topPages: [] });
});
app.get('/api/adsense/summary', async (req, res) => {
  if (!process.env.ADSENSE_ACCOUNT_ID || !process.env.GOOGLE_SERVICE_ACCOUNT_JSON) {
    return res.json({ connected: false, reason: 'AdSense not configured on server. Set ADSENSE_ACCOUNT_ID + GOOGLE_SERVICE_ACCOUNT_JSON in server env only.', estimatedEarnings: null, impressions: null, clicks: null, ctr: null });
  }
  return res.json({ connected: false, reason: 'AdSense credentials present but AdSense API call not implemented yet — add it in server.js', estimatedEarnings: null, impressions: null, clicks: null, ctr: null });
});

// Payments webhook — verify signature on server, NEVER in frontend
app.post('/api/payments/webhook', (req, res) => {
  // Example: Stripe: require STRIPE_WEBHOOK_SECRET in env and verify with stripe SDK.
  // JazzCash / Easypaisa: verify hash / checksum here with server secrets.
  // For Phase 1, log + acknowledge. Do NOT trust unverified webhooks in production.
  console.log('[webhook]', req.headers['content-type'], JSON.stringify(req.body).slice(0, 500));
  res.json({ received: true, note: 'Webhook received. Add signature verification with server secrets before marking orders paid.' });
});

// Helpful 404 for /api/* so dashboard can tell "backend up but endpoint missing" vs "backend down"
app.use('/api', (req, res) => res.status(404).json({ ok: false, error: 'API route not found: ' + req.path, hint: 'Check /api/health for available endpoints' }));

app.listen(PORT, () => console.log(`Playbeat Admin API running on http://localhost:${PORT} — test http://localhost:${PORT}/api/health`));
