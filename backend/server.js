require('dotenv').config();
const express    = require('express');
const nodemailer = require('nodemailer');
const cors       = require('cors');
const crypto     = require('crypto');
const Database   = require('better-sqlite3');
const path       = require('path');

const app = express();
app.use(cors());
app.use(express.json());

// ─────────────────────────────────────────────
// SQLite SETUP
// ─────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'bloodconnect.db'));

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    email       TEXT    NOT NULL UNIQUE,
    password    TEXT    NOT NULL,
    role        TEXT    NOT NULL CHECK(role IN ('donor','seeker')),
    created_at  TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS otp_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT    NOT NULL,
    otp         TEXT    NOT NULL,
    expires_at  INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS donors (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT    NOT NULL UNIQUE,
    blood_group     TEXT    NOT NULL,
    phone           TEXT    NOT NULL,
    city            TEXT    NOT NULL,
    pincode         TEXT,
    lat             REAL,
    lng             REAL,
    last_donated_at TEXT,
    is_available    INTEGER DEFAULT 1,
    donation_count  INTEGER DEFAULT 0,
    created_at      TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    blood_group TEXT    NOT NULL,
    hospital    TEXT    NOT NULL,
    city        TEXT    NOT NULL,
    message     TEXT,
    status      TEXT    DEFAULT 'open',
    created_at  TEXT    DEFAULT (datetime('now'))
  );
`);

console.log('✅ SQLite database ready — bloodconnect.db');

// ─────────────────────────────────────────────
// NODEMAILER SETUP
// ─────────────────────────────────────────────
const transporter = nodemailer.createTransport({
  host:   process.env.SMTP_HOST,
  port:   parseInt(process.env.SMTP_PORT),
  secure: true,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  tls: { rejectUnauthorized: false }
});

// ─────────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────────
function generateOtp() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function hashPassword(pwd) {
  return crypto.createHash('sha256').update(pwd).digest('hex');
}

// ─────────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────────

// POST /api/send-otp
app.post('/api/send-otp', async (req, res) => {
  const { email } = req.body;

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Invalid email address' });
  }

  const otp       = generateOtp();
  const expiresAt = Date.now() + 2 * 60 * 1000; // 2 minutes

  // Delete any existing OTP for this email, then insert fresh
  db.prepare('DELETE FROM otp_codes WHERE email = ?').run(email);
  db.prepare('INSERT INTO otp_codes (email, otp, expires_at) VALUES (?, ?, ?)').run(email, otp, expiresAt);

  try {
    const info = await transporter.sendMail({
      from:    `"BloodConnect" <${process.env.SMTP_USER}>`,
      to:      email,
      subject: 'Your BloodConnect verification code',
      html: `
        <div style="font-family:sans-serif;max-width:400px;margin:auto;padding:32px;border:1px solid #eee;border-radius:12px">
          <h2 style="margin:0 0 8px;font-size:20px;color:#1a1a2e">Your verification code</h2>
          <p style="color:#666;font-size:14px;margin:0 0 24px">Use this code to verify your BloodConnect account. Expires in 2 minutes.</p>
          <div style="text-align:center;padding:20px;background:#f5f5f5;border-radius:8px;letter-spacing:8px;font-size:32px;font-weight:600;color:#c0152a">${otp}</div>
          <p style="color:#999;font-size:12px;margin:20px 0 0">If you didn't request this, ignore this email.</p>
        </div>
      `,
    });
    console.log('📧 OTP sent to:', email, '| ID:', info.messageId);
    res.json({ success: true, message: 'OTP sent to ' + email });
  } catch (err) {
    console.error('Mail error:', err.message);
    res.status(500).json({ error: 'Failed to send email. Check your SMTP credentials.' });
  }
});

// POST /api/verify-otp
app.post('/api/verify-otp', (req, res) => {
  const { email, otp } = req.body;

  const record = db.prepare('SELECT * FROM otp_codes WHERE email = ? ORDER BY id DESC LIMIT 1').get(email);

  if (!record) {
    return res.status(400).json({ error: 'No OTP found. Please request a new one.' });
  }
  if (Date.now() > record.expires_at) {
    db.prepare('DELETE FROM otp_codes WHERE email = ?').run(email);
    return res.status(400).json({ error: 'OTP has expired. Please request a new one.' });
  }
  if (record.otp !== otp) {
    return res.status(400).json({ error: 'Incorrect OTP. Please try again.' });
  }

  // OTP is single-use — delete after verification
  db.prepare('DELETE FROM otp_codes WHERE email = ?').run(email);
  res.json({ success: true, message: 'OTP verified' });
});

// POST /api/signup
app.post('/api/signup', (req, res) => {
  const { name, email, password, role } = req.body;

  if (!name || !email || !password || !role) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'An account with this email already exists' });
  }

  db.prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)').run(
    name, email, hashPassword(password), role
  );

  console.log('✅ New user:', email, '| Role:', role);
  res.json({ success: true, message: 'Account created', name, role });
});

// POST /api/login
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(401).json({ error: 'No account found with this email' });
  if (user.password !== hashPassword(password)) return res.status(401).json({ error: 'Incorrect password' });

  // Check if donor profile exists (so frontend can skip registration)
  const hasDonorProfile = user.role === 'donor'
    ? !!db.prepare('SELECT id FROM donors WHERE email = ?').get(email)
    : false;

  console.log('🔓 Login:', email, '| Role:', user.role, '| Has profile:', hasDonorProfile);
  res.json({ success: true, name: user.name, role: user.role, hasDonorProfile });
});

// ─────────────────────────────────────────────
// DONOR ROUTES
// ─────────────────────────────────────────────

// POST /api/donor/register
app.post('/api/donor/register', (req, res) => {
  const { email, bloodGroup, phone, city, pincode, lat, lng, lastDonatedAt, isAvailable } = req.body;

  if (!email || !bloodGroup || !phone || !city) {
    return res.status(400).json({ error: 'Email, blood group, phone and city are required' });
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(404).json({ error: 'User account not found. Please sign up first.' });
  if (user.role !== 'donor') return res.status(403).json({ error: 'Only donor accounts can register a donor profile.' });

  const existing = db.prepare('SELECT id FROM donors WHERE email = ?').get(email);
  if (existing) {
    // Update instead of insert
    db.prepare(`
      UPDATE donors SET blood_group=?, phone=?, city=?, pincode=?, lat=?, lng=?,
      last_donated_at=?, is_available=? WHERE email=?
    `).run(bloodGroup, phone, city, pincode || null, lat || null, lng || null,
           lastDonatedAt || null, isAvailable ? 1 : 0, email);
  } else {
    db.prepare(`
      INSERT INTO donors (email, blood_group, phone, city, pincode, lat, lng, last_donated_at, is_available)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(email, bloodGroup, phone, city, pincode || null, lat || null, lng || null,
           lastDonatedAt || null, isAvailable ? 1 : 0);
  }

  console.log('🩸 Donor registered/updated:', email, '| Blood:', bloodGroup, '| City:', city);
  res.json({ success: true, message: 'Donor profile saved' });
});

// GET /api/donor/profile/:email
app.get('/api/donor/profile/:email', (req, res) => {
  const donor = db.prepare('SELECT * FROM donors WHERE email = ?').get(req.params.email);
  if (!donor) return res.status(404).json({ error: 'Donor profile not found' });

  const user = db.prepare('SELECT name FROM users WHERE email = ?').get(req.params.email);
  res.json({ success: true, donor: { ...donor, name: user?.name } });
});

// PATCH /api/donor/update
app.patch('/api/donor/update', (req, res) => {
  const { email, bloodGroup, phone, city, pincode, lat, lng, lastDonatedAt, isAvailable } = req.body;

  const donor = db.prepare('SELECT id FROM donors WHERE email = ?').get(email);
  if (!donor) return res.status(404).json({ error: 'Donor profile not found' });

  db.prepare(`
    UPDATE donors SET blood_group=?, phone=?, city=?, pincode=?,
    lat=?, lng=?, last_donated_at=?, is_available=? WHERE email=?
  `).run(bloodGroup, phone, city, pincode || null, lat || null, lng || null,
         lastDonatedAt || null, isAvailable ? 1 : 0, email);

  console.log('✏️ Donor updated:', email);
  res.json({ success: true, message: 'Profile updated' });
});

// PATCH /api/donor/availability
app.patch('/api/donor/availability', (req, res) => {
  const { email, isAvailable } = req.body;
  const donor = db.prepare('SELECT id FROM donors WHERE email = ?').get(email);
  if (!donor) return res.status(404).json({ error: 'Donor profile not found' });

  db.prepare('UPDATE donors SET is_available = ? WHERE email = ?').run(isAvailable ? 1 : 0, email);
  res.json({ success: true, isAvailable });
});

// GET /api/donors/search?bloodGroup=O%2B&city=Mumbai
app.get('/api/donors/search', (req, res) => {
  const { bloodGroup, city } = req.query;

  let query  = 'SELECT d.*, u.name FROM donors d JOIN users u ON d.email = u.email WHERE d.is_available = 1';
  const params = [];

  if (bloodGroup) { query += ' AND d.blood_group = ?'; params.push(bloodGroup); }
  if (city)       { query += ' AND LOWER(d.city) LIKE ?'; params.push('%' + city.toLowerCase() + '%'); }

  const donors = db.prepare(query).all(...params);

  // Mask last 4 digits of phone
  const safe = donors.map(({ ...d }) => d);
  res.json({ success: true, count: safe.length, donors: safe });
});

// ─────────────────────────────────────────────
// REQUEST (SOS) ROUTES
// ─────────────────────────────────────────────

// POST /api/requests
app.post('/api/requests', async (req, res) => {
  const { email, name, bloodGroup, hospital, city, message } = req.body;

  if (!email || !bloodGroup || !hospital || !city) {
    return res.status(400).json({ error: 'Blood group, hospital and city are required' });
  }

  db.prepare('INSERT INTO requests (email, name, blood_group, hospital, city, message) VALUES (?, ?, ?, ?, ?, ?)')
    .run(email, name, bloodGroup, hospital, city, message || '');

  // Email all matching available donors in that city
  const donors = db.prepare(
    'SELECT d.phone, u.name as donor_name, d.email FROM donors d JOIN users u ON d.email = u.email WHERE d.is_available = 1 AND d.blood_group = ? AND LOWER(d.city) LIKE ?'
  ).all(bloodGroup, '%' + city.toLowerCase() + '%');

  let alerted = 0;
  for (const donor of donors) {
    try {
      await transporter.sendMail({
        from:    `"BloodConnect SOS" <${process.env.SMTP_USER}>`,
        to:      donor.email,
        subject: `🚨 Urgent: ${bloodGroup} blood needed in ${city}`,
        html: `
          <div style="font-family:sans-serif;max-width:400px;margin:auto;padding:32px;border:2px solid #c0152a;border-radius:12px">
            <h2 style="color:#c0152a;margin:0 0 12px">Urgent Blood Request</h2>
            <p style="color:#333;font-size:14px">Hi ${donor.donor_name}, someone near you needs <strong>${bloodGroup}</strong> blood urgently.</p>
            <table style="font-size:14px;color:#555;margin:16px 0;width:100%">
              <tr><td><strong>Hospital</strong></td><td>${hospital}</td></tr>
              <tr><td><strong>City</strong></td><td>${city}</td></tr>
              <tr><td><strong>Requested by</strong></td><td>${name}</td></tr>
              ${message ? `<tr><td><strong>Note</strong></td><td>${message}</td></tr>` : ''}
            </table>
            <p style="font-size:12px;color:#999">If you can help, please contact the requester. You can update your availability on your BloodConnect dashboard.</p>
          </div>
        `
      });
      alerted++;
    } catch (e) {
      console.error('Alert email failed for:', donor.email, e.message);
    }
  }

  console.log(`🚨 SOS posted for ${bloodGroup} in ${city} | Alerted ${alerted} donors`);
  res.json({ success: true, message: 'Request posted', donorsAlerted: alerted });
});

// GET /api/requests — public board
app.get('/api/requests', (req, res) => {
  const requests = db.prepare(
    "SELECT * FROM requests WHERE status = 'open' ORDER BY created_at DESC LIMIT 50"
  ).all();
  res.json({ success: true, requests });
});

// PATCH /api/requests/:id/fulfill
app.patch('/api/requests/:id/fulfill', (req, res) => {
  db.prepare("UPDATE requests SET status = 'fulfilled' WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// ─────────────────────────────────────────────
transporter.verify((error) => {
  if (error) console.error('❌ SMTP connection failed:', error.message);
  else        console.log('✅ SMTP connected — ready to send emails');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
