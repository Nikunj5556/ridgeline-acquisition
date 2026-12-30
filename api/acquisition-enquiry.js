import { createHmac } from 'node:crypto';

const { SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY } = process.env;
const TYPES = ['Game studio', 'Publisher', 'Gaming portal', 'Digital agency', 'Investor / entrepreneur', 'Other'];
const BUDGETS = ['Under ₹50,000', '₹50,000–₹75,000', '₹75,000–₹1,00,000', '₹1,00,000–₹1,50,000', '₹1,50,000+', 'Prefer to discuss'];
const TIMELINES = ['Within 7 days', 'Within 30 days', 'Within 90 days', 'Exploring options'];
const value = (x, max) => typeof x === 'string' ? x.trim().slice(0, max + 1) : '';
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const reply = (res, status, body) => res.status(status).json(body);

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return reply(res, 405, { error: 'Method not allowed.' });
  }

  // The browser submits from the same origin. No open CORS policy.
  if (req.headers['sec-fetch-site'] === 'cross-site') return reply(res, 403, { error: 'Invalid request origin.' });
  try {
    if (req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) {
      return reply(res, 403, { error: 'Invalid request origin.' });
    }
  } catch { return reply(res, 403, { error: 'Invalid request origin.' }); }
  if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
    return reply(res, 415, { error: 'Send JSON.' });
  }
  if (Number(req.headers['content-length']) > 12000) return reply(res, 413, { error: 'Request is too large.' });
  let body = req.body;
  try {
    if (typeof body === 'string') {
      if (Buffer.byteLength(body) > 12000) return reply(res, 413, { error: 'Request is too large.' });
      body = JSON.parse(body);
    }
    if (!body || Array.isArray(body) || typeof body !== 'object') throw Error();
    if (Buffer.byteLength(JSON.stringify(body)) > 12000) return reply(res, 413, { error: 'Request is too large.' });
  } catch { return reply(res, 400, { error: 'Invalid enquiry.' }); }

  // Honeypot. Quietly reject automated submissions without inserting them.
  if (value(body.website_confirm, 200)) return reply(res, 400, { error: 'Invalid enquiry.' });
  const name = value(body.name, 100), email = value(body.email, 254).toLowerCase();
  const company = value(body.company, 160), phone = value(body.phone, 40);
  const buyer_type = value(body.buyer_type, 60), budget = value(body.budget, 60);
  const timeline = value(body.timeline, 60), message = value(body.message, 3000);
  if (name.length < 2 || name.length > 100 || email.length > 254 || !emailPattern.test(email) ||
      company.length > 160 || phone.length > 40 || !TYPES.includes(buyer_type) ||
      !BUDGETS.includes(budget) || !TIMELINES.includes(timeline) ||
      message.length < 10 || message.length > 3000 || body.consent !== true) {
    return reply(res, 400, { error: 'Please check all required fields and confirm the contact permission.' });
  }

  // Both legacy and new Supabase elevated keys can be supplied under the requested variable name.
  // The anon/public key is kept in server configuration for compatibility, but never used for inserts.
  if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !SUPABASE_SERVICE_ROLE_KEY) {
    console.error('Acquisition enquiry: Supabase configuration missing.');
    return reply(res, 503, { error: 'Enquiries are temporarily unavailable. Please contact us by email or WhatsApp.' });
  }
  try {
    const db = new URL(SUPABASE_URL);
    if (db.protocol !== 'https:' || db.username || db.password) throw Error('Invalid database URL');
    const ip = String(req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown').split(',')[0].trim().slice(0, 128);
    // Store only a keyed digest, never a raw IP address.
    const rateKey = createHmac('sha256', SUPABASE_SERVICE_ROLE_KEY).update(ip).digest('hex');
    const headers = { apikey: SUPABASE_SERVICE_ROLE_KEY, 'Content-Type': 'application/json' };
    if (SUPABASE_SERVICE_ROLE_KEY.split('.').length === 3) headers.Authorization = 'Bearer ' + SUPABASE_SERVICE_ROLE_KEY;
    const response = await fetch(new URL('/rest/v1/rpc/submit_ridgeline_acquisition_enquiry', db), {
      method: 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(10000),
      body: JSON.stringify({
        p_name: name, p_email: email, p_company: company, p_phone: phone,
        p_buyer_type: buyer_type, p_budget: budget, p_timeline: timeline,
        p_message: message, p_rate_key: rateKey
      })
    });
    if (!response.ok) {
      console.error('Acquisition enquiry: database returned', response.status);
      throw Error('Database request failed');
    }
    const inserted = await response.json();
    if (inserted === false) {
      res.setHeader('Retry-After', '900');
      return reply(res, 429, { error: 'Too many enquiries recently. Please try again later or contact us directly.' });
    }
    if (inserted !== true) throw Error('Unexpected database response');
    return reply(res, 201, { success: true });
  } catch (err) {
    console.error('Acquisition enquiry: submission failed', err.name);
    return reply(res, 503, { error: 'Unable to submit right now. Your information has not been confirmed as received. Please try again or contact us directly.' });
  }
}
