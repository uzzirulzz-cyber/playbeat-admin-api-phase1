
// Cloudflare Worker version of Playbeat Admin API — deploy with `npx wrangler deploy`
// Secrets via `wrangler secret put STRIPE_SECRET_KEY` etc. NEVER in code or frontend.
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,Authorization', 'Content-Type': 'application/json' };
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });
    const json = (obj, status=200) => new Response(JSON.stringify(obj), { status, headers: cors });
    if (url.pathname === '/api/health') return json({ ok:true, service:'playbeat-admin-api-worker', endpoints:['/api/overview','/api/orders','/api/products','/api/users','/api/analytics/summary','/api/adsense/summary','/api/payments/webhook'] });
    // Phase 1 Worker: read real data from R2 (PLAYBEAT_R2) or D1 (PLAYBEAT_DB) if bound, otherwise empty real shape.
    // Replace the stubs below with R2/D1 reads — do NOT return fake numbers.
    if (url.pathname === '/api/overview') return json({ totalRevenue:0, currency:'PKR', totalOrders:0, totalUsers:0, totalProducts:0, inStock:0, lowStock:0, outOfStock:0, paidOrders:0, pendingOrders:0, source:'worker — connect R2/D1 for real data', lastUpdated:new Date().toISOString() });
    if (url.pathname === '/api/orders') return json([]);
    if (url.pathname === '/api/products') return json([]);
    if (url.pathname === '/api/users') return json([]);
    if (url.pathname === '/api/analytics/summary') return json({ connected:false, reason:'GA4 not configured on server. Set GA4_PROPERTY_ID + service account in Worker secrets.', users:null, sessions:null, pageviews:null, topPages:[] });
    if (url.pathname === '/api/adsense/summary') return json({ connected:false, reason:'AdSense not configured on server.', estimatedEarnings:null, impressions:null, clicks:null, ctr:null });
    if (url.pathname === '/api/payments/webhook' && request.method === 'POST') return json({ received:true, note:'Add signature verification with Worker secrets before marking orders paid.' });
    if (url.pathname.startsWith('/api/')) return json({ ok:false, error:'API route not found: '+url.pathname, hint:'Check /api/health' }, 404);
    return new Response('Playbeat Admin API Worker — use /api/health', { headers: cors });
  }
}
