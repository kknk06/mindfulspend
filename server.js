const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
const port = process.env.PORT || 3000;
const required = ['DATABASE_URL', 'JWT_SECRET'];
for (const key of required) if (!process.env[key]) throw new Error(key + ' environment variable is required');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined, max: 10, idleTimeoutMillis: 30000 });
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false });
const cookieName = 'mindfulspend_session';
const cookieOptions = { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/', maxAge: 7 * 24 * 60 * 60 * 1000 };
async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS user_data (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    state JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}
function issueSession(res, user) {
  const token = jwt.sign({ sub: String(user.id), email: user.email }, process.env.JWT_SECRET, { expiresIn: '7d' });
  res.cookie(cookieName, token, cookieOptions);
}
function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.[cookieName] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: '請先登入' });
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = { id: Number(payload.sub), email: payload.email };
    next();
  } catch { return res.status(401).json({ error: '登入已逾期，請重新登入' }); }
}
const cookieParser = require('cookie-parser');
app.use(cookieParser());
app.post('/api/auth/register', authLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: '請輸入有效的電子郵件地址' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: '密碼長度需為 8 至 72 個字元' });
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query('INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email', [email, hash]);
    issueSession(res, result.rows[0]);
    res.status(201).json({ user: { email: result.rows[0].email } });
  } catch (err) { if (err.code === '23505') return res.status(409).json({ error: '這個電子郵件已經註冊，請直接登入' }); next(err); }
});
app.post('/api/auth/login', authLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await pool.query('SELECT id,email,password_hash FROM users WHERE email=$1', [email]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: '電子郵件或密碼不正確' });
    issueSession(res, user);
    res.json({ user: { email: user.email } });
  } catch (err) { next(err); }
});
app.get('/api/auth/me', requireAuth, (req, res) => res.json({ user: { email: req.user.email } }));
app.post('/api/auth/logout', (req, res) => { res.clearCookie(cookieName, { ...cookieOptions, maxAge: undefined }); res.json({ ok: true }); });
app.get('/api/data', requireAuth, async (req, res, next) => {
  try { const result = await pool.query('SELECT state FROM user_data WHERE user_id=$1', [req.user.id]); res.json({ state: result.rows[0]?.state ?? null }); }
  catch (err) { next(err); }
});
app.put('/api/data', requireAuth, async (req, res, next) => {
  try {
    const state = req.body?.state;
    if (!state || typeof state !== 'object' || Array.isArray(state) || JSON.stringify(state).length > 1500000) return res.status(400).json({ error: '資料格式不正確或超過大小限制' });
    if (!Array.isArray(state.transactions) || !Array.isArray(state.goals) || typeof state.profile !== 'object') return res.status(400).json({ error: '帳本資料格式不完整' });
    await pool.query('INSERT INTO user_data(user_id,state) VALUES($1,$2::jsonb) ON CONFLICT(user_id) DO UPDATE SET state=EXCLUDED.state, updated_at=NOW()', [req.user.id, JSON.stringify(state)]);
    res.json({ ok: true });
  } catch (err) { next(err); }
});
app.get('/api/health', async (req, res) => { try { await pool.query('SELECT 1'); res.json({ ok: true }); } catch { res.status(503).json({ ok: false }); } });
app.use(express.static(__dirname, { extensions: ['html'] }));
app.get('*', (req, res) => res.sendFile(require('path').join(__dirname, 'index.html')));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: '伺服器發生錯誤，請稍後再試' }); });
initDb().then(() => app.listen(port, () => console.log('MindfulSpend listening on ' + port))).catch(err => { console.error('Database initialization failed', err); process.exit(1); });
