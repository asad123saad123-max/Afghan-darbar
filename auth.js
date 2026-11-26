'use strict';
const crypto = require('crypto');
const { db } = require('./db');

const PROD = process.env.NODE_ENV === 'production';
const COOKIE = PROD ? '__Host-ad_sid' : 'ad_sid';
const TTL = 8 * 60 * 60 * 1000; // 8 hours
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');

function createSession(res, adminId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const csrf = crypto.randomBytes(24).toString('base64url');
  db.prepare('INSERT INTO sessions(token_hash, admin_id, csrf, expires_at) VALUES(?,?,?,?)')
    .run(sha(token), adminId, csrf, Date.now() + TTL);
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: TTL, path: '/' });
  return csrf;
}

function destroySession(req, res) {
  const t = req.cookies && req.cookies[COOKIE];
  if (t) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha(t));
  res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' });
}

function requireAuth(req, res, next) {
  const t = req.cookies && req.cookies[COOKIE];
  if (!t) return res.status(401).json({ error: 'Not signed in' });
  const row = db.prepare(`SELECT s.csrf, s.expires_at, a.id AS admin_id, a.username
                          FROM sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = ?`).get(sha(t));
  if (!row || row.expires_at < Date.now()) return res.status(401).json({ error: 'Session expired' });
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const sent = Buffer.from(String(req.get('x-csrf-token') || ''));
    const want = Buffer.from(row.csrf);
    if (sent.length !== want.length || !crypto.timingSafeEqual(sent, want)) {
      return res.status(403).json({ error: 'Invalid CSRF token' });
    }
  }
  req.admin = row;
  next();
}

function audit(adminId, action, detail) {
  db.prepare('INSERT INTO audit_log(admin_id, action, detail, created_at) VALUES(?,?,?,?)')
    .run(adminId || null, action, detail || null, Date.now());
}

module.exports = { createSession, destroySession, requireAuth, audit };
