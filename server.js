'use strict';
require('dotenv').config({ quiet: true });
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const { db } = require('./db');
const { globalLimiter } = require('./security');

const PROD = process.env.NODE_ENV === 'production';
const PUB = path.join(__dirname, '..', 'public');
const allowed = (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
const RETENTION_DAYS = Math.max(1, Number(process.env.RETENTION_DAYS) || 180);

const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY) || process.env.TRUST_PROXY);

// CSP: the homepage has inline scripts, so allow exactly those by hash (no 'unsafe-inline' for scripts).
function inlineScriptHashes() {
  const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
  const out = [];
  const re = /<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) out.push(`'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  return out;
}
const directives = {
  defaultSrc: ["'none'"],
  scriptSrc: ["'self'", ...inlineScriptHashes()],
  styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
  fontSrc: ['https://fonts.gstatic.com'],
  imgSrc: ["'self'", 'data:'],
  connectSrc: ["'self'"],
  formAction: ["'self'"],
  frameAncestors: ["'none'"],
  baseUri: ["'none'"],
  objectSrc: ["'none'"],
};
if (PROD) directives.upgradeInsecureRequests = [];

app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives },
  frameguard: { action: 'deny' },
  hsts: PROD ? { maxAge: 31536000, includeSubDomains: true } : false,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  crossOriginEmbedderPolicy: false,
}));
app.use((req, res, next) => {
  res.set('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=()');
  next();
});

// Minimal access log: method, path, status. No IPs, bodies or personal data.
app.use((req, res, next) => {
  res.on('finish', () => { if (req.path.startsWith('/api')) console.log(`${req.method} ${req.path} ${res.statusCode}`); });
  next();
});

app.use(globalLimiter);
app.use(cookieParser());
app.use(express.json({ limit: '20kb' }));

// ---- API ----
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.get('origin');
  if (origin) {
    let ok = allowed.includes(origin);
    try { ok = ok || new URL(origin).host === req.get('host'); } catch (e) { ok = false; }
    if (!ok) return res.status(403).json({ error: 'Forbidden' });
  }
  if (req.method !== 'DELETE' && !req.is('application/json')) return res.status(415).json({ error: 'JSON only' });
  next();
});
if (allowed.length) app.use('/api/public', cors({ origin: allowed, methods: ['GET', 'POST'], credentials: false }));
app.use('/api/public', require('./routes/public'));
app.use('/api/admin', require('./routes/admin'));
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

// ---- Website ----
app.get('/admin', (req, res) => {
  res.set('X-Robots-Tag', 'noindex, nofollow');
  res.sendFile(path.join(PUB, 'admin.html'));
});
app.get('/healthz', (req, res) => res.type('text').send('ok'));
app.use(express.static(PUB, { index: 'index.html', extensions: ['html'], dotfiles: 'ignore', maxAge: PROD ? '1h' : 0 }));
app.use((req, res) => res.status(404).type('text').send('Not found'));

// ---- Errors: never leak stack traces ----
app.use((err, req, res, next) => {
  const status = err.status && err.status < 500 ? err.status : 500;
  if (status === 500) console.error('Server error:', err.message);
  res.status(status).json({ error: status === 500 ? 'Server error' : 'Bad request' });
});

// ---- Data retention: delete old personal data automatically ----
function purge() {
  const cutoff = Date.now() - RETENTION_DAYS * 86400000;
  const n = {
    reservations: db.prepare('DELETE FROM reservations WHERE created_at < ?').run(cutoff).changes,
    orders: db.prepare('DELETE FROM orders WHERE created_at < ?').run(cutoff).changes,
    messages: db.prepare('DELETE FROM messages WHERE created_at < ?').run(cutoff).changes,
  };
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  db.prepare('DELETE FROM audit_log WHERE created_at < ?').run(Date.now() - 365 * 86400000);
  if (n.reservations + n.orders + n.messages) console.log('Retention purge:', JSON.stringify(n));
}
purge();
setInterval(purge, 24 * 3600 * 1000).unref();

const port = Number(process.env.PORT) || 3000;
const server = app.listen(port, process.env.HOST || '0.0.0.0', () => console.log(`Afghan Darbar running on port ${port}`));
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => { db.close(); process.exit(0); }));
