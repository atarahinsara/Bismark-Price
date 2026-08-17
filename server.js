require('dotenv').config();

const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const path = require('path');
const bcrypt = require('bcryptjs');
const mysql = require('mysql2/promise');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const SESSION_SECRET = process.env.SESSION_SECRET;
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_HOURS || 12) * 60 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = Math.max(1, Number(process.env.LOGIN_MAX_ATTEMPTS || 5));
const LOGIN_WINDOW_MS = Math.max(1, Number(process.env.LOGIN_WINDOW_MINUTES || 15)) * 60 * 1000;
const LOCKOUT_MS = Math.max(1, Number(process.env.LOCKOUT_MINUTES || 30)) * 60 * 1000;
const BCRYPT_ROUNDS = Math.max(12, Number(process.env.BCRYPT_ROUNDS || 12));

if (NODE_ENV === 'production' && (!SESSION_SECRET || SESSION_SECRET.length < 32)) {
  throw new Error('SESSION_SECRET must be at least 32 characters in production.');
}

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'mysql',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'bismark',
  password: process.env.DB_PASSWORD || 'bismark_dev_password',
  database: process.env.DB_NAME || 'bismark_price',
  waitForConnections: true,
  connectionLimit: 10
});

class MySqlSessionStore extends session.Store {
  async get(sessionId, callback) {
    try {
      const [rows] = await pool.execute(
        'SELECT data FROM sessions WHERE session_id = ? AND expires_at > NOW() LIMIT 1',
        [sessionId]
      );
      if (!rows[0]) return callback(null, null);
      await pool.execute('UPDATE sessions SET last_seen_at = NOW() WHERE session_id = ?', [sessionId]);
      return callback(null, JSON.parse(rows[0].data));
    } catch (error) {
      return callback(error);
    }
  }

  async set(sessionId, value, callback) {
    try {
      const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
      await pool.execute(
        `INSERT INTO sessions (session_id, user_id, data, expires_at)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE user_id = VALUES(user_id), data = VALUES(data),
           expires_at = VALUES(expires_at), last_seen_at = CURRENT_TIMESTAMP`,
        [sessionId, value.user?.id || null, JSON.stringify(value), expiresAt]
      );
      callback?.(null);
    } catch (error) {
      callback?.(error);
    }
  }

  async destroy(sessionId, callback) {
    try {
      await pool.execute('DELETE FROM sessions WHERE session_id = ?', [sessionId]);
      callback?.(null);
    } catch (error) {
      callback?.(error);
    }
  }

  async touch(sessionId, value, callback) {
    try {
      await pool.execute(
        'UPDATE sessions SET expires_at = ?, last_seen_at = NOW() WHERE session_id = ?',
        [new Date(Date.now() + SESSION_TTL_MS), sessionId]
      );
      callback?.(null);
    } catch (error) {
      callback?.(error);
    }
  }
}

app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);
app.use((req, res, next) => {
  res.set({
    'Referrer-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'self'; frame-ancestors 'none'"
  });
  next();
});
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(express.json({ limit: '20kb' }));
app.use(session({
  store: new MySqlSessionStore(),
  name: 'bismark.sid',
  secret: SESSION_SECRET || 'development-only-change-this-before-production',
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.COOKIE_SECURE === 'true' || NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: SESSION_TTL_MS
  }
}));

function clientIp(req) {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function newToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function tokensMatch(actual, expected) {
  if (!actual || !expected) return false;
  const a = Buffer.from(actual);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function csrfProtection(req, res, next) {
  if (tokensMatch(req.body?._csrf || req.get('x-csrf-token'), req.session.csrfToken)) return next();
  return res.status(403).json({ error: 'Invalid CSRF token.' });
}

function requireAdmin(req, res, next) {
  if (req.session.user?.role === 'admin') return next();
  if (req.accepts('html')) return res.redirect('/admin/login');
  return res.status(401).json({ error: 'Authentication required.' });
}

async function audit(userId, action, req, details = null) {
  await pool.execute(
    'INSERT INTO audit_logs (user_id, action, ip_address, user_agent, details) VALUES (?, ?, ?, ?, ?)',
    [userId || null, action, clientIp(req), req.get('user-agent') || null, details ? JSON.stringify(details) : null]
  );
}

async function ensureDatabaseStructure() {
  await pool.query(`CREATE TABLE IF NOT EXISTS sessions (
    session_id VARCHAR(128) NOT NULL, user_id BIGINT UNSIGNED NULL, data LONGTEXT NOT NULL,
    expires_at DATETIME NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (session_id), KEY sessions_user_id_index (user_id), KEY sessions_expires_at_index (expires_at),
    CONSTRAINT sessions_user_id_foreign FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);
  await pool.query(`CREATE TABLE IF NOT EXISTS login_attempts (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, email VARCHAR(255) NOT NULL, ip_address VARCHAR(45) NOT NULL,
    attempts INT UNSIGNED NOT NULL DEFAULT 0, window_started_at DATETIME NOT NULL,
    locked_until DATETIME NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id), UNIQUE KEY login_attempts_email_ip_unique (email, ip_address)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);
  await pool.query(`CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, user_id BIGINT UNSIGNED NULL, action VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NULL, user_agent TEXT NULL, details JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (id), KEY audit_logs_user_id_index (user_id),
    CONSTRAINT audit_logs_user_id_foreign FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INT UNSIGNED NOT NULL DEFAULT 0');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until DATETIME NULL');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at DATETIME NULL');
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at DATETIME NULL');
  await pool.query('DELETE FROM sessions WHERE expires_at <= NOW()');
}

async function ensureAdminUser() {
  const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;
  if (!email || !password) return;
  const [rows] = await pool.execute('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
  if (rows[0] && process.env.ADMIN_RESET_PASSWORD !== 'true') return;
  const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  await pool.execute(
    `INSERT INTO users (name, email, password, role, email_verified_at)
     VALUES (?, ?, ?, 'admin', NOW())
     ON DUPLICATE KEY UPDATE name = VALUES(name), password = VALUES(password),
       role = 'admin', email_verified_at = COALESCE(email_verified_at, NOW())`,
    [process.env.ADMIN_NAME || 'Bismark Admin', email, hash]
  );
}

async function checkRateLimit(email, ip) {
  const [rows] = await pool.execute(
    'SELECT * FROM login_attempts WHERE email = ? AND ip_address = ? LIMIT 1',
    [email, ip]
  );
  const attempt = rows[0];
  if (!attempt) return { blocked: false };
  return { blocked: attempt.locked_until && new Date(attempt.locked_until) > new Date() };
}

async function recordFailure(email, ip, userId) {
  const now = Date.now();
  const [rows] = await pool.execute(
    'SELECT * FROM login_attempts WHERE email = ? AND ip_address = ? LIMIT 1',
    [email, ip]
  );
  let count = 1;
  let windowStartedAt = new Date(now);
  if (rows[0] && now - new Date(rows[0].window_started_at).getTime() < LOGIN_WINDOW_MS) {
    count = Number(rows[0].attempts) + 1;
    windowStartedAt = new Date(rows[0].window_started_at);
  }
  const lockedUntil = count >= LOGIN_MAX_ATTEMPTS ? new Date(now + LOCKOUT_MS) : null;
  await pool.execute(
    `INSERT INTO login_attempts (email, ip_address, attempts, window_started_at, locked_until)
     VALUES (?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE attempts = VALUES(attempts), window_started_at = VALUES(window_started_at),
       locked_until = VALUES(locked_until)`,
    [email, ip, count, windowStartedAt, lockedUntil]
  );
  if (userId) {
    await pool.execute(
      'UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?',
      [count, lockedUntil, userId]
    );
  }
  return { captchaRequired: count >= 2, locked: Boolean(lockedUntil) };
}

async function clearFailures(email, ip, userId) {
  await pool.execute('DELETE FROM login_attempts WHERE email = ? AND ip_address = ?', [email, ip]);
  await pool.execute(
    'UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW() WHERE id = ?',
    [userId]
  );
}

app.get('/', (req, res) => res.redirect(req.session.user ? '/admin/dashboard' : '/admin/login'));
app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', database: 'ok', service: 'bismark-price-control' });
  } catch {
    res.status(503).json({ status: 'error', database: 'unavailable', service: 'bismark-price-control' });
  }
});

app.get('/admin/login', (req, res) => {
  if (req.session.user) return res.redirect('/admin/dashboard');
  return res.sendFile(path.join(__dirname, 'public', 'admin', 'login.html'));
});

app.get('/admin/auth/challenge', (req, res) => {
  req.session.csrfToken ||= newToken();
  if (process.env.CAPTCHA_ENABLED !== 'false' && req.session.requiresCaptcha && !req.session.captcha) {
    const left = crypto.randomInt(2, 10);
    const right = crypto.randomInt(1, 10);
    req.session.captcha = { answer: String(left + right), question: `${left} + ${right} = ?` };
  }
  res.json({
    csrfToken: req.session.csrfToken,
    captcha: req.session.captcha ? { required: true, question: req.session.captcha.question } : { required: false }
  });
});

app.post('/admin/login', csrfProtection, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const ip = clientIp(req);
  if (!email || !password) return res.redirect('/admin/login?error=1');

  try {
    const limited = await checkRateLimit(email, ip);
    if (limited.blocked) return res.redirect('/admin/login?error=locked');

    if (process.env.CAPTCHA_ENABLED !== 'false' && req.session.requiresCaptcha) {
      if (!tokensMatch(String(req.body.captcha || ''), req.session.captcha?.answer)) {
        await audit(null, 'login_captcha_failed', req, { email });
        return res.redirect('/admin/login?error=captcha');
      }
    }

    const [rows] = await pool.execute(
      'SELECT id, name, email, password, role, locked_until FROM users WHERE email = ? LIMIT 1',
      [email]
    );
    const user = rows[0];
    const valid = Boolean(user) && await bcrypt.compare(password, user.password);
    const userLocked = user?.locked_until && new Date(user.locked_until) > new Date();

    if (!valid || userLocked) {
      const state = await recordFailure(email, ip, user?.id);
      req.session.requiresCaptcha = process.env.CAPTCHA_ENABLED !== 'false' && state.captchaRequired;
      delete req.session.captcha;
      await pool.execute(
        'INSERT INTO login_logs (user_id, ip_address, user_agent, success) VALUES (?, ?, ?, false)',
        [user?.id || null, ip, req.get('user-agent') || null]
      );
      await audit(user?.id, userLocked || state.locked ? 'login_locked' : 'login_failed', req, { email });
      return res.redirect(`/admin/login?error=${userLocked || state.locked ? 'locked' : '1'}`);
    }

    await clearFailures(email, ip, user.id);
    await pool.execute(
      'INSERT INTO login_logs (user_id, ip_address, user_agent, success) VALUES (?, ?, ?, true)',
      [user.id, ip, req.get('user-agent') || null]
    );
    req.session.regenerate(async (error) => {
      if (error) return res.status(500).send('Unable to start a secure session.');
      req.session.user = { id: user.id, name: user.name, email: user.email, role: user.role };
      req.session.csrfToken = newToken();
      await audit(user.id, 'login_succeeded', req);
      return req.session.save(() => res.redirect('/admin/dashboard'));
    });
  } catch (error) {
    console.error('Login error:', error);
    return res.status(500).send('Database connection error');
  }
});

app.get('/admin/dashboard', requireAdmin, (_req, res) =>
  res.sendFile(path.join(__dirname, 'public', 'admin', 'dashboard.html'))
);

app.get('/admin/api/session', requireAdmin, async (req, res) => {
  const [sessions] = await pool.execute(
    `SELECT session_id, created_at, last_seen_at, expires_at FROM sessions
     WHERE user_id = ? AND expires_at > NOW() ORDER BY last_seen_at DESC`,
    [req.session.user.id]
  );
  res.json({ user: req.session.user, csrfToken: req.session.csrfToken, currentSessionId: req.sessionID, sessions });
});

app.post('/admin/api/sessions/:sessionId/revoke', requireAdmin, csrfProtection, async (req, res) => {
  const target = req.params.sessionId;
  if (target === req.sessionID) return res.status(400).json({ error: 'Use logout to end the current session.' });
  const [result] = await pool.execute('DELETE FROM sessions WHERE session_id = ? AND user_id = ?', [target, req.session.user.id]);
  if (!result.affectedRows) return res.status(404).json({ error: 'Session not found.' });
  await audit(req.session.user.id, 'session_revoked', req, { sessionId: target });
  return res.status(204).end();
});

app.post('/admin/logout', requireAdmin, csrfProtection, async (req, res) => {
  const userId = req.session.user.id;
  await audit(userId, 'logout', req);
  req.session.destroy(() => {
    res.clearCookie('bismark.sid');
    res.redirect('/admin/login');
  });
});

async function start() {
  await pool.query('SELECT 1');
  await ensureDatabaseStructure();
  await ensureAdminUser();
  app.listen(PORT, () => console.log(`Bismark Price Control running on http://localhost:${PORT}`));
}

start().catch((error) => {
  console.error('Failed to start:', error);
  process.exit(1);
});
