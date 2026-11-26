'use strict';
const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');

const dir = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

const db = new Database(path.join(dir, 'darbar.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
CREATE TABLE IF NOT EXISTS menu_items(
  id INTEGER PRIMARY KEY, category TEXT NOT NULL, grp TEXT NOT NULL, name TEXT NOT NULL,
  variant TEXT NOT NULL DEFAULT '', price INTEGER NOT NULL CHECK(price >= 0),
  veg TEXT NOT NULL DEFAULT '', available INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS reservations(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, party_size INTEGER NOT NULL,
  date TEXT NOT NULL, time TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_res_phone ON reservations(phone, created_at);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, type TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', total INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'new', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ord_phone ON orders(phone, created_at);
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  name TEXT NOT NULL, price INTEGER NOT NULL, qty INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL, handled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_failures(
  username TEXT PRIMARY KEY, count INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, admin_id INTEGER, action TEXT NOT NULL, detail TEXT, created_at INTEGER NOT NULL);
`);

module.exports = { db };
