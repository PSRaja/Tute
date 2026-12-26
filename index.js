const path = require('path');
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const crypto = require('crypto');
const { OAuth2Client } = require('google-auth-library');

// Reads .env on your computer. On Render, the variables come from the dashboard.
try { process.loadEnvFile(); } catch (err) { if (err.code !== 'ENOENT') throw err; }

const { DATABASE_URL, JWT_SECRET, PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET) throw new Error('Set DATABASE_URL and JWT_SECRET');

const { GOOGLE_CLIENT_ID, BREVO_API_KEY, MAIL_FROM } = process.env;
const APP_URL = process.env.APP_URL || `http://localhost:${PORT}`;
const google = new OAuth2Client();
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');
const validPassword = (p) => typeof p === 'string' && p.length >= 8 && Buffer.byteLength(p) <= 72;

const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
app.set('trust proxy', 1); // Render sits in front of your app
app.use(express.json());
// Only the public folder is visible to visitors
app.use(express.static(path.join(__dirname, 'public')));

const makeToken = (id) => jwt.sign({ sub: String(id) }, JWT_SECRET, { expiresIn: '1h' });

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });

function readInput(body) {
  const { email, password } = body || {};
  if (typeof email !== 'string' || typeof password !== 'string') return null;
  return { email: email.trim().toLowerCase(), password };
}

app.post('/signup', limiter, async (req, res) => {
  const input = readInput(req.body);
  // bcrypt only uses the first 72 bytes of a password
  if (!input || !input.email.includes('@') || input.password.length < 8 ||
      Buffer.byteLength(input.password) > 72) {
    return res.status(400).json({ error: 'Valid email and password (8 to 72 characters) required' });
  }
  const hash = await bcrypt.hash(input.password, 12);
  try {
    const { rows } = await db.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
      [input.email, hash]
    );
    res.status(201).json({ token: makeToken(rows[0].id) });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    throw err;
  }
});

app.post('/login', limiter, async (req, res) => {
  const input = readInput(req.body);
  if (!input) return res.status(400).json({ error: 'Email and password required' });
  const { rows } = await db.query('SELECT * FROM users WHERE email = $1', [input.email]);
  const user = rows[0];
  if (!user || !user.password_hash || !(await bcrypt.compare(input.password, user.password_hash))) {
    return res.status(401).json({ error: 'Wrong email or password' });
  }
  res.json({ token: makeToken(user.id) });
});

function requireLogin(req, res, next) {
  const [type, token] = (req.headers.authorization || '').split(' ');
  try {
    if (type !== 'Bearer') throw new Error('No token');
    req.userId = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }).sub;
    next();
  } catch {
    res.status(401).json({ error: 'Please log in' });
  }
}

app.get('/me', requireLogin, async (req, res) => {
  const { rows } = await db.query('SELECT id, email FROM users WHERE id = $1', [req.userId]);
  if (!rows[0]) return res.status(404).json({ error: 'User not found' });
  res.json(rows[0]);
});

// The browser needs the Google client ID (it is not a secret)
app.get('/config', (req, res) => res.json({ googleClientId: GOOGLE_CLIENT_ID || null }));

app.post('/google', limiter, async (req, res) => {
  let info;
  try {
    if (!GOOGLE_CLIENT_ID) throw new Error('Google login is not set up');
    const ticket = await google.verifyIdToken({ idToken: req.body?.credential, audience: GOOGLE_CLIENT_ID });
    info = ticket.getPayload();
    if (!info.email_verified) throw new Error('Email not verified');
  } catch {
    return res.status(401).json({ error: 'Google login failed' });
  }
  const email = info.email.toLowerCase();
  let { rows } = await db.query('SELECT id FROM users WHERE google_sub = $1', [info.sub]);
  if (!rows[0]) {
    // Link to an existing account only when Google controls that email address.
    // The old password is removed in case someone else signed up with this email.
    if (email.endsWith('@gmail.com') || info.hd) {
      ({ rows } = await db.query(
        `UPDATE users SET google_sub = $1, password_hash = NULL, reset_hash = NULL
         WHERE email = $2 AND google_sub IS NULL RETURNING id`, [info.sub, email]));
    }
    if (!rows[0]) {
      ({ rows } = await db.query(
        'INSERT INTO users (email, google_sub) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING id',
        [email, info.sub]));
    }
  }
  if (!rows[0]) return res.status(409).json({ error: 'Please log in with your password' });
  res.json({ token: makeToken(rows[0].id) });
});

async function sendResetEmail(email, link) {
  if (!BREVO_API_KEY || !MAIL_FROM) {
    // Testing on your own computer: show the link in the terminal
    if (APP_URL.startsWith('http://localhost')) console.log('Reset link:', link);
    else console.error('Email is not set up: add BREVO_API_KEY and MAIL_FROM');
    return;
  }
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sender: { email: MAIL_FROM, name: 'Tutorila' },
      to: [{ email }],
      subject: 'Reset your password',
      textContent: `Open this link within 30 minutes to set a new password:\n${link}\n\nIf you did not ask for this, ignore this email.`
    })
  });
  if (!res.ok) console.error('Email failed:', res.status, await res.text());
}

app.post('/forgot', limiter, async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const token = crypto.randomBytes(32).toString('hex');
  const { rowCount } = await db.query(
    "UPDATE users SET reset_hash = $1, reset_expires = now() + interval '30 minutes' WHERE email = $2",
    [sha256(token), email]);
  if (rowCount) sendResetEmail(email, `${APP_URL}/reset.html#token=${token}`).catch((e) => console.error(e.message));
  // Same answer either way, so nobody can find out who has an account
  res.json({ message: 'If that email has an account, a reset link has been sent.' });
});

app.post('/reset', limiter, async (req, res) => {
  const { token, password } = req.body || {};
  if (typeof token !== 'string' || !validPassword(password)) {
    return res.status(400).json({ error: 'Password must be 8 to 72 characters' });
  }
  const hash = await bcrypt.hash(password, 12);
  const { rowCount } = await db.query(
    `UPDATE users SET password_hash = $1, reset_hash = NULL, reset_expires = NULL
     WHERE reset_hash = $2 AND reset_expires > now()`, [hash, sha256(token)]);
  if (!rowCount) return res.status(400).json({ error: 'This link has expired. Ask for a new one.' });
  res.json({ message: 'Password changed. You can log in now.' });
});

async function start() {
  // Creates the table the first time the server runs
  await db.query(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now()
  )`);
  await db.query(`ALTER TABLE users
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS google_sub TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS reset_hash TEXT,
    ADD COLUMN IF NOT EXISTS reset_expires TIMESTAMPTZ`);
  app.listen(PORT, '0.0.0.0', () => console.log(`Server is running at http://localhost:${PORT}`));
}

start().catch((err) => {
  console.error('Could not start:', err.message);
  process.exit(1);
});
