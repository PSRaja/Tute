const path = require('path');
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

// Reads .env on your computer. On Render, the variables come from the dashboard.
try { process.loadEnvFile(); } catch (err) { if (err.code !== 'ENOENT') throw err; }

const { DATABASE_URL, JWT_SECRET, PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET) throw new Error('Set DATABASE_URL and JWT_SECRET');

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
  if (!user || !(await bcrypt.compare(input.password, user.password_hash))) {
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

async function start() {
  // Creates the table the first time the server runs
  await db.query(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now()
  )`);
  app.listen(PORT, '0.0.0.0', () => console.log(`Server is running at http://localhost:${PORT}`));
}

start().catch((err) => {
  console.error('Could not start:', err.message);
  process.exit(1);
});
