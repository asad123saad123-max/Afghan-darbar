'use strict';
const { z } = require('zod');

// Strip control characters (keep tab/newline), trim.
const clean = (s) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ' ').trim();
const text = (min, max) => z.string().max(max * 4).transform(clean).pipe(z.string().min(min).max(max));

// Indian mobile numbers: optional +91 / 91 / 0 prefix, stored as the 10 digits.
const phone = z.string().max(20)
  .transform((s) => s.replace(/[\s\-()]/g, ''))
  .pipe(z.string().regex(/^(\+91|91|0)?[6-9]\d{9}$/))
  .transform((s) => s.slice(-10));

const consent = z.literal(true);

// Current date/time in India (IST, UTC+5:30), independent of server timezone.
function ist() {
  const base = Date.now() + 19800000;
  const d = new Date(base);
  return {
    date: d.toISOString().slice(0, 10),
    minutes: d.getUTCHours() * 60 + d.getUTCMinutes(),
    plusDays: (n) => new Date(base + n * 86400000).toISOString().slice(0, 10),
  };
}

function badRequest(res, err) {
  const fields = [...new Set(err.issues.map((i) => String(i.path[0] ?? '')))].filter(Boolean);
  return res.status(400).json({ error: 'Please check the highlighted fields.', fields });
}

module.exports = { z, text, phone, consent, ist, badRequest };
