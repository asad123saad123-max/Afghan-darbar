'use strict';
const rateLimit = require('express-rate-limit');

const make = (windowMs, limit, error) =>
  rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => res.status(429).json({ error: error || 'Too many requests. Please try again later.' }),
  });

module.exports = {
  globalLimiter: make(15 * 60 * 1000, 600),                       // every request, per IP
  formLimiter: make(60 * 60 * 1000, 10, 'Too many submissions from this device. Please call us on 070203 21784.'),
  loginLimiter: make(15 * 60 * 1000, 10, 'Too many login attempts. Try again in 15 minutes.'),
  adminLimiter: make(60 * 1000, 120),                             // admin API per IP
};
