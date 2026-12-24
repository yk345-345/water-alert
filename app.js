const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'paani_alert_karachi_secret_2026';
const COOLDOWN_MS = 30 * 60 * 1000;
const TANKER_PRICE = 5000;

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// --- SQLITE DATABASE SETUP ---
const db = new sqlite3.Database('./paani_alert.db', (err) => {
  if (err) console.error('DB Error:', err.message);
  else console.log('Connected to SQLite database.');
});

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    area TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'resident',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    area TEXT NOT NULL,
    message TEXT NOT NULL,
    user_id INTEGER,
    timestamp_ms INTEGER NOT NULL,
    time_label TEXT NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    area TEXT NOT NULL,
    status TEXT DEFAULT 'new',
    photo TEXT,
    x INTEGER,
    y INTEGER,
    user_id INTEGER,
    time_label TEXT NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS tankers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    area TEXT NOT NULL,
    channel TEXT NOT NULL,
    paid INTEGER DEFAULT 0,
    user_id INTEGER,
    time_label TEXT NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL,
    name TEXT NOT NULL,
    area TEXT NOT NULL,
    channel TEXT NOT NULL,
    amount INTEGER NOT NULL,
    verified_by INTEGER,
    time_label TEXT NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`);

  db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('payment', ?)`, [
    JSON.stringify({ bank: '', jazzcash: '', easypaisa: '' })
  ]);
});

// --- HELPER MIDDLEWARES ---
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Login required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired session' });
    req.user = user;
    next();
  });
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

function formatTimeLabel() {
  const now = new Date();
  return (
    now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) +
    ' • ' +
    now.toLocaleDateString([], { day: '2-digit', month: 'short' })
  );
}

// --- 1. AUTH ROUTES ---
app.post('/api/auth/signup', (req, res) => {
  const { name, area, email, password } = req.body;
  if (!name || !area || !email || !password || password.length < 6) {
    return res.status(400).json({ error: 'All fields required (password min 6 chars)' });
  }
  const cleanEmail = email.trim().toLowerCase();
  const hashed = bcrypt.hashSync(password, 10);

  db.get(`SELECT COUNT(*) as count FROM users`, [], (err, row) => {
    const role = row && row.count === 0 ? 'admin' : 'resident';
    db.run(
      `INSERT INTO users (name, area, email, password, role) VALUES (?, ?, ?, ?, ?)`,
      [name.trim(), area.trim(), cleanEmail, hashed, role],
      function (insertErr) {
        if (insertErr) return res.status(400).json({ error: 'Email already registered' });
        const user = { id: this.lastID, name: name.trim(), area: area.trim(), email: cleanEmail, role };
        const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
        res.json({ token, user });
      }
    );
  });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  db.get(`SELECT * FROM users WHERE email = ?`, [email.trim().toLowerCase()], (err, row) => {
    if (err || !row || !bcrypt.compareSync(password, row.password)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    const user = { id: row.id, name: row.name, area: row.area, email: row.email, role: row.role };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  });
});

// --- 2. INITIAL STATE ROUTE ---
app.get('/api/state', (req, res) => {
  db.all(`SELECT * FROM alerts ORDER BY id DESC LIMIT 50`, [], (err, alerts) => {
    db.all(`SELECT * FROM reports ORDER BY id DESC`, [], (err2, reports) => {
      db.all(`SELECT * FROM tankers ORDER BY id ASC`, [], (err3, tankers) => {
        db.all(`SELECT * FROM receipts ORDER BY id DESC LIMIT 50`, [], (err4, receipts) => {
          db.get(`SELECT value FROM settings WHERE key = 'payment'`, [], (err5, payRow) => {
            const payment = payRow ? JSON.parse(payRow.value) : { bank: '', jazzcash: '', easypaisa: '' };
            res.json({
              alerts: alerts || [],
              reports: reports || [],
              tankers: (tankers || []).map((t) => ({ ...t, paid: Boolean(t.paid) })),
              receipts: receipts || [],
              payment
            });
          });
        });
      });
    });
  });
});

// --- 3. PAANI GHANTI (SERVER-ENFORCED 30m COOLDOWN) ---
app.post('/api/alerts', authenticateToken, (req, res) => {
  const area = (req.body.area || '').trim();
  if (!area) return res.status(400).json({ error: 'Area is required' });

  db.get(`SELECT timestamp_ms FROM alerts WHERE area = ? ORDER BY id DESC LIMIT 1`, [area], (err, last) => {
    const now = Date.now();
    if (last && now - last.timestamp_ms < COOLDOWN_MS) {
      const remSec = Math.ceil((COOLDOWN_MS - (now - last.timestamp_ms)) / 1000);
      return res.status(429).json({ error: `Cooldown active for ${area}. Wait ${Math.ceil(remSec / 60)}m.` });
    }

    const time_label = formatTimeLabel();
    const message = `Water arrived in ${area}! Turn on your motor. (${req.user.name})`;

    db.run(
      `INSERT INTO alerts (area, message, user_id, timestamp_ms, time_label) VALUES (?, ?, ?, ?, ?)`,
      [area, message, req.user.id, now, time_label],
      function (insertErr) {
        if (insertErr) return res.status(500).json({ error: 'Failed to save alert' });
        res.json({ id: this.lastID, area, message, time: time_label, timestamp_ms: now });
      }
    );
  });
});

// --- 4. REPORTS ROUTES ---
app.post('/api/reports', authenticateToken, (req, res) => {
  const { type, area, photo } = req.body;
  if (!type || !area) return res.status(400).json({ error: 'Type and area required' });

  const x = Math.floor(Math.random() * 72) + 14;
  const y = Math.floor(Math.random() * 68) + 16;
  const time_label = formatTimeLabel();

  db.run(
    `INSERT INTO reports (type, area, status, photo, x, y, user_id, time_label) VALUES (?, ?, 'new', ?, ?, ?, ?, ?)`,
    [type.trim(), area.trim(), photo || '', x, y, req.user.id, time_label],
    function (insertErr) {
      if (insertErr) return res.status(500).json({ error: 'Failed to save report' });
      res.json({ id: this.lastID, type, area, status: 'new', photo, x, y, time: time_label });
    }
  );
});

app.patch('/api/reports/:id/status', authenticateToken, requireAdmin, (req, res) => {
  const { status } = req.body;
  if (!['new', 'progress', 'fixed'].includes(status)) return res.status(400).json({ error: 'Invalid status' });

  db.run(`UPDATE reports SET status = ? WHERE id = ?`, [status, req.params.id], function (err) {
    if (err) return res.status(500).json({ error: 'Update failed' });
    res.json({ success: true });
  });
});

app.delete('/api/reports/:id', authenticateToken, requireAdmin, (req, res) => {
  db.run(`DELETE FROM reports WHERE id = ?`, [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: 'Delete failed' });
    res.json({ success: true });
  });
});

// --- 5. TANKER QUEUE & RECEIPTS ---
app.post('/api/tankers', authenticateToken, (req, res) => {
  const { name, area, channel } = req.body;
  if (!name || !area || !channel) return res.status(400).json({ error: 'All fields required' });

  const prefix = (area.replace(/[^a-zA-Z]/g, '').slice(0, 3) || 'KHI').toUpperCase();
  const ref = `PA-${prefix}-${Math.floor(1000 + Math.random() * 9000)}`;
  const time_label = formatTimeLabel();

  db.run(
    `INSERT INTO tankers (ref, name, area, channel, paid, user_id, time_label) VALUES (?, ?, ?, ?, 0, ?, ?)`,
    [ref, name.trim(), area.trim(), channel.trim(), req.user.id, time_label],
    function (insertErr) {
      if (insertErr) return res.status(500).json({ error: 'Failed to join queue' });
      res.json({ id: this.lastID, ref, name: name.trim(), area: area.trim(), channel, paid: false, time: time_label });
    }
  );
});

app.post('/api/tankers/:id/verify', authenticateToken, requireAdmin, (req, res) => {
  db.get(`SELECT * FROM tankers WHERE id = ?`, [req.params.id], (err, tanker) => {
    if (err || !tanker) return res.status(404).json({ error: 'Entry not found' });

    db.get(`SELECT COUNT(*) as count FROM tankers WHERE LOWER(area) = LOWER(?)`, [tanker.area], (err2, row) => {
      const count = row && row.count > 0 ? row.count : 1;
      const amount = Math.round(TANKER_PRICE / count);
      const time_label = formatTimeLabel();

      db.run(`UPDATE tankers SET paid = 1 WHERE id = ?`, [tanker.id], () => {
        db.run(
          `INSERT INTO receipts (ref, name, area, channel, amount, verified_by, time_label) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [tanker.ref, tanker.name, tanker.area, tanker.channel, amount, req.user.id, time_label],
          function (err3) {
            if (err3) return res.status(500).json({ error: 'Receipt save failed' });
            res.json({
              id: this.lastID,
              ref: tanker.ref,
              name: tanker.name,
              area: tanker.area,
              channel: tanker.channel,
              amount,
              time: time_label
            });
          }
        );
      });
    });
  });
});

app.delete('/api/tankers/:id', authenticateToken, requireAdmin, (req, res) => {
  db.run(`DELETE FROM tankers WHERE id = ?`, [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: 'Delete failed' });
    res.json({ success: true });
  });
});

// --- 6. ADMIN PAYMENT SETTINGS ---
app.put('/api/settings/payment', authenticateToken, requireAdmin, (req, res) => {
  const payload = JSON.stringify({
    bank: (req.body.bank || '').trim(),
    jazzcash: (req.body.jazzcash || '').trim(),
    easypaisa: (req.body.easypaisa || '').trim()
  });
  db.run(`UPDATE settings SET value = ? WHERE key = 'payment'`, [payload], (err) => {
    if (err) return res.status(500).json({ error: 'Failed to save settings' });
    res.json({ success: true });
  });
});

app.listen(PORT, () => console.log(`Pas`))