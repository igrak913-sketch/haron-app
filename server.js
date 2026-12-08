'use strict';

// API-сервер лаунчера HaronVisLoader. Запуск: node server.js
// Аккаунты лежат в public.users (PK — числовой id аккаунта, пароль в колонке password).
// Регистрация и покупка подписок — через сайт Haron Visuals.
// Заявки на сброс HWID — в public.hwid_requests.
// Секреты (DATABASE_URL, JWT_SECRET) читаются из .env и никогда не логируются.
require('dotenv').config();

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');

const { pool } = require('./db');

const PORT = Number(process.env.PORT) || 3000;
const INTEGRITY_FILE = process.env.INTEGRITY_FILE
  ? path.resolve(process.env.INTEGRITY_FILE)
  : path.join(__dirname, 'launcher-integrity.json');
const LAUNCHER_FILE = path.join(__dirname, 'private', 'HaronVisuals-Setup.exe');
const GATE_MAX_AGE_MS = 1000 * 60 * 60 * 24 * 30;

function readIntegrityManifest() {
  try {
    if (!fs.existsSync(INTEGRITY_FILE)) return null;
    const m = JSON.parse(fs.readFileSync(INTEGRITY_FILE, 'utf8'));
    if (!m || !Array.isArray(m.entries) || typeof m.sig !== 'string') return null;
    return m;
  } catch (_) {
    return null;
  }
}


if (!process.env.JWT_SECRET) {
  console.error('[api] JWT_SECRET is not set — добавь его в .env');
  process.exit(1);
}

const app = express();
app.use(cors());
app.use(express.json());

app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(`${req.method} ${req.path} → ${res.statusCode} (${Date.now() - start}ms)`);
  });
  next();
});

function authenticateToken(req, res, next) {
  const header = req.headers['authorization'] || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Требуется авторизация' });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = { id: payload.id, username: payload.username };
    next();
  } catch (_) {
    return res.status(403).json({ error: 'Недействительный токен' });
  }
}

function serverError(res, err, tag) {
  console.error('[api] ' + tag + ':', err && err.message ? err.message : err);
  return res.status(500).json({ error: 'Внутренняя ошибка сервера' });
}

// ---------------------------------------------------------------------------
// Часть 6: динамический AES-ключ .jar (ротация вручную, автоматизация — позже).
// Ключ хранится в CLIENT_AES_KEY (Render → Environment → Variables), формат:
// 64 hex-символа (32 байта). Ротация при сборке нового .jar:
//   1) node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
//   2) перешифруй jar новым ключом: node encrypt.js plain.jar dist-encrypted/haron-enc.jar
//   3) обнови CLIENT_AES_KEY на Render и загрузи новый jar на сервер/хостинг
//   4) раз в N релизов (рекомендую N=4..8) повторяй — старые лаунчеры с прежним
//      ключом перестают открывать новый jar; launch-token/gate при этом не трогаются.
// ---------------------------------------------------------------------------

// Часть 1: /api/client/key отдаёт ключ РАЗБИТЫЙ на 4 части по 8 байт,
// перемешанные случайно, + order для правильной сборки на клиенте.
// Полный ключ по сети больше не передаётся.
function shuffle4(a) {
  const r = a.slice();
  for (let i = r.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const t = r[i]; r[i] = r[j]; r[j] = t;
  }
  return r;
}

app.post('/api/client/key', authenticateToken, (req, res) => {
  try {
    const keyHex = String(process.env.CLIENT_AES_KEY || process.env.AES_KEY || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(keyHex)) {
      console.error('[api] client/key: CLIENT_AES_KEY не задан или неверный формат (нужно 64 hex)');
      return res.status(500).json({ error: 'Ключ шифрования не настроен' });
    }
    const keyBuf = Buffer.from(keyHex, 'hex');
    const chunks = [];
    for (let i = 0; i < 4; i++) chunks.push(Buffer.from(keyBuf.subarray(i * 8, i * 8 + 8)));
    keyBuf.fill(0);
    // parts[k] = chunks[perm[k]]; order[chunk] = позиция этого чанка в parts,
    // чтобы клиент собрал: key = parts[order[0]] + parts[order[1]] + ...
    const perm = shuffle4([0, 1, 2, 3]);
    const parts = perm.map((c) => chunks[c].toString('hex'));
    const order = [];
    for (let chunk = 0; chunk < 4; chunk++) order[chunk] = perm.indexOf(chunk);
    for (const c of chunks) c.fill(0);
    return res.json({ parts, order });
  } catch (e) {
    return serverError(res, e, 'client/key');
  }
});

// ---------------------------------------------------------------------------
// Часть 7: suspicious_activity — журнал подозрительных действий + rate-limit.
// ---------------------------------------------------------------------------

const SUSPICIOUS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS suspicious_activity (
  id SERIAL PRIMARY KEY,
  tg_id BIGINT,
  action TEXT,
  details TEXT,
  ip TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`;
pool.query(SUSPICIOUS_TABLE_SQL)
  .then(() => console.log('[api] suspicious_activity ready'))
  .catch((e) => console.error('[api] suspicious_activity create failed:', e.message));

const FAIL_ACTIONS = ['login_failed', 'verify_failed', 'launch_token_failed'];
const RATE_WINDOW = '5 minutes';
const RATE_MAX_FAILS = 5;
const RATE_BLOCK = '30 minutes';

function clientIp(req) {
  const x = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return (x || String(req.ip || '')).slice(0, 64);
}

async function logSuspicious(tgId, action, details, ip) {
  try {
    await pool.query(
      'INSERT INTO suspicious_activity (tg_id, action, details, ip) VALUES ($1, $2, $3, $4)',
      [tgId == null ? null : Number(tgId), String(action), String(details || '').slice(0, 300), String(ip || '').slice(0, 64)],
    );
  } catch (e) {
    console.error('[api] logSuspicious:', e.message);
  }
}

// Блокировка: >=5 фейлов за 5 минут (по tg_id, анонимные фейлы — по ip) → 30 минут.
// Срабатывание пишет rate_limited; такие записи сами держат блок 30 минут после
// последней попытки, не засчитываясь как фейлы.
async function isRateBlocked(tgId, ip) {
  try {
    const keyCond = tgId == null ? 'tg_id IS NULL AND ip = $1' : 'tg_id = $1';
    const keyVal = tgId == null ? String(ip || '') : Number(tgId);
    const fails = await pool.query(
      `SELECT count(*)::int AS c FROM suspicious_activity
       WHERE ${keyCond} AND action = ANY($2) AND created_at > NOW() - $3::interval`,
      [keyVal, [...FAIL_ACTIONS], RATE_WINDOW],
    );
    if (Number(fails.rows[0].c) >= RATE_MAX_FAILS) return true;
    const rl = await pool.query(
      `SELECT count(*)::int AS c FROM suspicious_activity
       WHERE ${keyCond} AND action = 'rate_limited' AND created_at > NOW() - $2::interval`,
      [keyVal, RATE_BLOCK],
    );
    return Number(rl.rows[0].c) > 0;
  } catch (e) {
    console.error('[api] isRateBlocked:', e.message);
    return false; // ошибки БД не должны блокировать легитимных юзеров
  }
}

async function rejectIfBlocked(req, res, tgId) {
  const ip = clientIp(req);
  if (await isRateBlocked(tgId, ip)) {
    await logSuspicious(tgId, 'rate_limited', 'повтор после блокировки', ip);
    res.status(429).json({ error: 'Слишком много попыток. Повтори через 30 минут' });
    return true;
  }
  return false;
}


app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const ip = clientIp(req);
    if (!username || !password) {
      await logSuspicious(null, 'login_failed', 'пустой логин или пароль', ip);
      if (await rejectIfBlocked(req, res, null)) return;
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }
    const loginValue = String(username);
    const r = await pool.query(
        `SELECT ${USER_COLUMNS} FROM public.users
         WHERE username = $1 OR vendor_username = $1
         ORDER BY CASE WHEN username = $1 THEN 0 ELSE 1 END
         LIMIT 1`,
        [loginValue],
    );
    const row = r.rows[0];
    if (!row) {
      await logSuspicious(null, 'login_failed', 'пользователь не найден: ' + String(username).slice(0, 32), ip);
      if (await rejectIfBlocked(req, res, null)) return;
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }
    if (await rejectIfBlocked(req, res, row.tg_id)) return;
    if (row.password !== String(password)) {
      await logSuspicious(row.tg_id, 'login_failed', 'неверный пароль', ip);
      if (await rejectIfBlocked(req, res, row.tg_id)) return;
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }
    const token = jwt.sign(
        { id: row.tg_id, username: row.vendor_username || row.username },
        process.env.JWT_SECRET,
        { expiresIn: '24h' },
    );
    return res.json({ token, ...accountPublic(row) });
  } catch (e) {
    return serverError(res, e, 'login');
  }
});

app.post('/api/hwid/check', authenticateToken, async (req, res) => {
  try {
    const { hwid } = req.body || {};
    if (!hwid) return res.status(400).json({ error: 'Не передан hwid' });
    const r = await pool.query('SELECT hwid FROM public.users WHERE tg_id = $1', [req.user.id]);
    const row = r.rows[0];
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    if (!row.hwid) {
      await pool.query('UPDATE public.users SET hwid = $1 WHERE tg_id = $2', [String(hwid), req.user.id]);
      return res.json({ ok: true });
    }
    if (row.hwid === String(hwid)) return res.json({ ok: true });
    await logSuspicious(req.user.id, 'verify_failed', 'hwid/check: привязка к другому ПК', clientIp(req));
    if (await rejectIfBlocked(req, res, req.user.id)) return;
    return res.status(403).json({ error: 'Аккаунт привязан к другому ПК' });
  } catch (e) {
    return serverError(res, e, 'hwid/check');
  }
});

app.post('/api/hwid/reset', authenticateToken, async (req, res) => {
  try {
    const { hwid } = req.body || {};
    if (!hwid) return res.status(400).json({ error: 'Не передан hwid' });
    const r = await pool.query('SELECT hwid FROM public.users WHERE tg_id = $1', [req.user.id]);
    const row = r.rows[0];
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    await pool.query(
        "INSERT INTO hwid_requests (user_id, old_hwid, new_hwid, status) VALUES ($1, $2, $3, 'pending')",
        [req.user.id, row.hwid, String(hwid)],
    );
    return res.json({ ok: true, message: 'Заявка отправлена на рассмотрение' });
  } catch (e) {
    return serverError(res, e, 'hwid/reset');
  }
});

const USER_COLUMNS = 'tg_id, username, vendor_username, password, hwid, sub_plan, sub_started, sub_expires, beta';

function subscriptionActive(row) {
  if (!row) return false;
  if (row.sub_plan === 'life') return true;
  return row.sub_expires ? new Date(row.sub_expires).getTime() > Date.now() : false;
}

function subscriptionDaysLeft(row) {
  if (!row) return 0;
  if (row.sub_plan === 'life') return -1;
  if (!row.sub_expires) return 0;
  const ms = new Date(row.sub_expires).getTime() - Date.now();
  return ms > 0 ? Math.ceil(ms / 86400000) : 0;
}

function accountPublic(row) {
  const lifetime = row.sub_plan === 'life';
  const active = subscriptionActive(row);
  const daysLeft = subscriptionDaysLeft(row);
  return {
    tg_id: row.tg_id,
    username: row.vendor_username || row.username,
    hwid: row.hwid || null,
    subscriptionActive: active,
    subscriptionFrozen: false,
    expiresAt: row.sub_expires || null,
    daysLeft,
    subscription: {
      plan: row.sub_plan || null,
      started: row.sub_started || null,
      expires: row.sub_expires || null,
      expires_at: row.sub_expires || null,
      active,
      lifetime,
      daysLeft,
    },
    beta: !!row.beta,
  };
}

app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const login = String(username || '').trim();
    const pass = String(password || '');
    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(login)) {
      return res.status(400).json({ error: 'Логин: 3-32 символа (буквы, цифры, _ . -)' });
    }
    if (pass.length < 6 || pass.length > 64) {
      return res.status(400).json({ error: 'Пароль должен быть от 6 до 64 символов' });
    }
    const exists = await pool.query(
      'SELECT 1 FROM public.users WHERE lower(username) = lower($1) OR lower(vendor_username) = lower($1) LIMIT 1',
      [login],
    );
    if (exists.rows[0]) return res.status(409).json({ error: 'Такой логин уже занят' });

    const r = await pool.query(
      `INSERT INTO public.users (tg_id, username, password)
       VALUES (nextval('site_user_id_seq'), $1, $2)
       RETURNING ${USER_COLUMNS}`,
      [login, pass],
    );
    const row = r.rows[0];
    const token = jwt.sign(
      { id: row.tg_id, username: row.username },
      process.env.JWT_SECRET,
      { expiresIn: '24h' },
    );
    return res.status(201).json({ token, ...accountPublic(row) });
  } catch (e) {
    return serverError(res, e, 'register');
  }
});

// Бесплатная активация отключена: подписка выдаётся только ключом активации.
app.post('/api/subscribe', authenticateToken, (_req, res) => {
  return res.status(410).json({ error: 'Активация теперь по ключу в личном кабинете' });
});

app.post('/api/beta/claim', authenticateToken, (_req, res) => {
  return res.status(410).json({ error: 'BETA-доступ активируется ключом в личном кабинете' });
});

app.get('/api/me', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT ${USER_COLUMNS} FROM public.users WHERE tg_id = $1`,
      [req.user.id],
    );
    const row = r.rows[0];
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    return res.json(accountPublic(row));
  } catch (e) {
    return serverError(res, e, 'me');
  }
});

// ---------------------------------------------------------------------------
// Ключи активации (FunPay автовыдача) и защищённая загрузка лаунчера.
// ---------------------------------------------------------------------------

const KEY_RE = /^HV-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

app.post('/api/keys/activate', authenticateToken, async (req, res) => {
  const key = String((req.body || {}).key || '').toUpperCase().replace(/\s+/g, '');
  if (!KEY_RE.test(key)) {
    return res.status(400).json({ error: 'Неверный формат ключа (пример: HV-ABCD-EFGH-2345)' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const keyResult = await client.query(
      'SELECT key, plan, used_by FROM activation_keys WHERE key = $1 FOR UPDATE',
      [key],
    );
    const keyRow = keyResult.rows[0];
    if (!keyRow) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Ключ не найден' });
    }
    if (keyRow.used_by) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Этот ключ уже был использован' });
    }

    const userResult = await client.query(
      `SELECT ${USER_COLUMNS} FROM public.users WHERE tg_id = $1 FOR UPDATE`,
      [req.user.id],
    );
    const user = userResult.rows[0];
    if (!user) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    let updated;
    if (keyRow.plan === 'beta') {
      if (user.beta) {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'BETA-доступ уже активен' });
      }
      if (!subscriptionActive(user)) {
        await client.query('ROLLBACK');
        return res.status(403).json({ error: 'Сначала активируйте подписку, затем BETA-ключ' });
      }
      updated = await client.query(
        `UPDATE public.users SET beta = TRUE WHERE tg_id = $1 RETURNING ${USER_COLUMNS}`,
        [req.user.id],
      );
    } else if (keyRow.plan === 'life') {
      if (user.sub_plan === 'life') {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'У вас уже Lifetime-подписка' });
      }
      updated = await client.query(
        `UPDATE public.users
         SET sub_plan = 'life', sub_started = COALESCE(sub_started, NOW()), sub_expires = NULL
         WHERE tg_id = $1 RETURNING ${USER_COLUMNS}`,
        [req.user.id],
      );
    } else if (keyRow.plan === '30' || keyRow.plan === '90') {
      if (user.sub_plan === 'life') {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'У вас уже Lifetime-подписка' });
      }
      const days = Number(keyRow.plan);
      const now = Date.now();
      const currentExpiry = user.sub_expires ? new Date(user.sub_expires).getTime() : 0;
      const base = Math.max(now, currentExpiry);
      const expires = new Date(base + days * 86400000);
      const started = subscriptionActive(user) && user.sub_started ? user.sub_started : new Date();
      updated = await client.query(
        `UPDATE public.users
         SET sub_plan = $1, sub_started = $2, sub_expires = $3
         WHERE tg_id = $4 RETURNING ${USER_COLUMNS}`,
        [String(days), started, expires.toISOString(), req.user.id],
      );
    } else {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Неизвестный тип ключа' });
    }

    await client.query(
      'UPDATE activation_keys SET used_by = $1, used_at = NOW() WHERE key = $2',
      [req.user.id, key],
    );
    await client.query('COMMIT');
    return res.json(accountPublic(updated.rows[0]));
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    return serverError(res, e, 'keys/activate');
  } finally {
    client.release();
  }
});

app.post('/api/launcher/download-token', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT ${USER_COLUMNS} FROM public.users WHERE tg_id = $1`,
      [req.user.id],
    );
    const row = r.rows[0];
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    if (!subscriptionActive(row)) {
      return res.status(403).json({ error: 'Сначала активируйте подписку ключом' });
    }
    const token = jwt.sign(
      { id: row.tg_id, purpose: 'launcher-download' },
      process.env.JWT_SECRET,
      { expiresIn: '10m' },
    );
    return res.json({ token });
  } catch (e) {
    return serverError(res, e, 'launcher/download-token');
  }
});

app.get('/api/launcher/download', async (req, res) => {
  try {
    const token = String(req.query.token || '');
    let payload;
    try {
      payload = jwt.verify(token, process.env.JWT_SECRET);
    } catch (_) {
      return res.status(403).json({ error: 'Ссылка на скачивание устарела' });
    }
    if (!payload || payload.purpose !== 'launcher-download') {
      return res.status(403).json({ error: 'Неверная ссылка на скачивание' });
    }
    const r = await pool.query(
      `SELECT ${USER_COLUMNS} FROM public.users WHERE tg_id = $1`,
      [payload.id],
    );
    const row = r.rows[0];
    if (!row || !subscriptionActive(row)) {
      return res.status(403).json({ error: 'Подписка не активна' });
    }
    if (!fs.existsSync(LAUNCHER_FILE)) {
      return res.status(404).json({ error: 'Файл лаунчера ещё не опубликован' });
    }
    res.setHeader('Cache-Control', 'no-store');
    return res.download(LAUNCHER_FILE, 'HaronVisuals-Setup.exe');
  } catch (e) {
    if (res.headersSent) return;
    return serverError(res, e, 'launcher/download');
  }
});

// ---------------------------------------------------------------------------
// Защита запуска: одноразовые launch-token'ы (лаунчер → игра).
// Тело запроса и значения токена в консоль не логируются.
// ---------------------------------------------------------------------------

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Одноразовый токен запуска. Живёт 5 минут, гасится при verify.
app.post('/api/launch-token', authenticateToken, async (req, res) => {
  try {
    const ip = clientIp(req);
    if (await rejectIfBlocked(req, res, req.user.id)) return;
    const r = await pool.query(
        `SELECT ${USER_COLUMNS} FROM public.users WHERE tg_id = $1`,
        [req.user.id],
    );
    const row = r.rows[0];
    if (!row) {
      await logSuspicious(req.user.id, 'launch_token_failed', 'пользователь не найден', ip);
      if (await rejectIfBlocked(req, res, req.user.id)) return;
      return res.status(404).json({ error: 'Пользователь не найден' });
    }
    if (!subscriptionActive(row)) {
      await logSuspicious(row.tg_id, 'launch_token_failed', 'подписка не активна', ip);
      if (await rejectIfBlocked(req, res, row.tg_id)) return;
      return res.status(403).json({ error: 'Подписка не активна. Оформите её на сайте Haron Visuals' });
    }

    // Часть 7: «повторный launch-token» — слишком частая выдача (>4 за 5 минут).
    const cnt = await pool.query(
        "SELECT count(*)::int AS c FROM launch_tokens WHERE tg_id = $1 AND created_at > NOW() - INTERVAL '5 minutes'",
        [row.tg_id],
    );
    if (Number(cnt.rows[0].c) >= 4) {
      await logSuspicious(row.tg_id, 'launch_token_failed', 'частая выдача токенов (>4 за 5 мин)', ip);
      if (await rejectIfBlocked(req, res, row.tg_id)) return;
    }

    const token = crypto.randomUUID();
    await pool.query(
        'INSERT INTO launch_tokens (token, tg_id, hwid) VALUES ($1, $2, $3)',
        [token, row.tg_id, row.hwid || null],
    );
    return res.json({ token });
  } catch (e) {
    return serverError(res, e, 'launch-token');
  }
});

// Первый «дыхатель» игры: гасит токен и сверяет HWID с привязкой аккаунта.
app.post('/api/game/verify', async (req, res) => {
  try {
    const { token, hwid } = req.body || {};
    const ip = clientIp(req);
    const tokenStr = typeof token === 'string' ? token : '';
    if (await rejectIfBlocked(req, res, null)) return;
    if (!UUID_RE.test(tokenStr)) {
      await logSuspicious(null, 'verify_failed', 'некорректный формат токена', ip);
      if (await rejectIfBlocked(req, res, null)) return;
      return res.status(403).json({ ok: false, reason: 'Токен недействителен или истёк' });
    }
    const r = await pool.query(
        "SELECT * FROM launch_tokens WHERE token = $1 AND used = FALSE " +
        "AND created_at > NOW() - INTERVAL '5 minutes'",
        [tokenStr],
    );
    const row = r.rows[0];
    if (!row) {
      await logSuspicious(null, 'verify_failed', 'токен не найден/истёк/погашен', ip);
      if (await rejectIfBlocked(req, res, null)) return;
      return res.status(403).json({ ok: false, reason: 'Токен недействителен или истёк' });
    }
    if (await rejectIfBlocked(req, res, row.tg_id)) return;
    if (String(row.hwid || '') !== String(hwid || '')) {
      await logSuspicious(row.tg_id, 'verify_failed', 'неверный HWID при verify', ip);
      if (await rejectIfBlocked(req, res, row.tg_id)) return;
      return res.status(403).json({ ok: false, reason: 'Неверный HWID' });
    }
    await pool.query(
        'UPDATE launch_tokens SET used = TRUE, last_seen = NOW() WHERE token = $1',
        [tokenStr],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'game/verify');
  }
});

// Периодический heartbeat работающей игры: держит last_seen актуальным.
app.post('/api/game/heartbeat', async (req, res) => {
  try {
    const { token } = req.body || {};
    const tokenStr = typeof token === 'string' ? token : '';
    if (!UUID_RE.test(tokenStr)) return res.status(403).json({ ok: false });
    const r = await pool.query(
        'SELECT * FROM launch_tokens WHERE token = $1 AND used = TRUE',
        [tokenStr],
    );
    if (!r.rows[0]) return res.status(403).json({ ok: false });
    await pool.query(
        'UPDATE launch_tokens SET last_seen = NOW() WHERE token = $1',
        [tokenStr],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'game/heartbeat');
  }
});

// Подписанный (Ed25519) манифест integrity лаунчера. Публичный: сами хеши и
// контрольные суммы не являются секретом, секрет — приватный ключ (только CI/сборка).
app.get('/api/launcher/integrity', (req, res) => {
  try {
    const m = readIntegrityManifest();
    if (!m) return res.status(404).json({ error: 'Интегрити-манифест ещё не опубликован' });
    const entries = m.entries.slice(0, 200).map((e) => ({
      hash: e.hash, build_id: e.build_id || '', ts: e.ts || 0,
      ...(e.gate ? { gate: e.gate } : {}),
    }));
    return res.json({ entries, sig: m.sig, build_id: m.build_id || '' });
  } catch (e) {
    return serverError(res, e, 'integrity');
  }
});

// Серверная валидация контрольной суммы критических методов клиента.
// gate считается в рантайме от самих функций (см. guard.gateReport) — если
// патчер правит логику, значение не совпадёт с эталоном этой сборки.
app.post('/api/launcher/gate', async (req, res) => {
  try {
    const { hwid, gate, build_id } = req.body || {};
    const gateStr = String(gate || '');
    if (!/^[0-9a-f]{8,64}$/.test(gateStr)) return res.status(400).json({ ok: false, error: 'bad gate' });
    const m = readIntegrityManifest();
    if (!m || !Array.isArray(m.entries)) return res.status(404).json({ ok: false, error: 'manifest missing' });
    const known = m.entries.some((e) => e && e.gate && e.gate === gateStr);
    if (!known) {
      console.warn('[api] gate mismatch:', { hwid: hwid ? String(hwid).slice(0, 16) : '-', build_id });
      return res.status(403).json({ ok: false, error: 'Контрольная сумма клиента не совпадает' });
    }
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'gate');
  }
});

// Часть 5: health-check (для лаунчера — сверка часов через Date-заголовок и ts).
app.get('/api/health', (req, res) => {
  res.set('Date', new Date().toUTCString());
  return res.json({ ok: true, ts: Date.now() });
});

// Часть 7: журнал подозрительных действий (только для админа, Bearer ADMIN_TOKEN).
app.get('/api/admin/suspicious', async (req, res) => {
  try {
    const admin = String(process.env.ADMIN_TOKEN || '');
    if (!admin) return res.status(503).json({ error: 'ADMIN_TOKEN не настроен' });
    const got = String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '');
    const a = Buffer.from(got);
    const b = Buffer.from(admin);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      await logSuspicious(null, 'admin_suspicious_failed', 'неверный токен админа', clientIp(req));
      return res.status(403).json({ error: 'Доступ запрещён' });
    }
    const r = await pool.query(
      'SELECT id, tg_id, action, details, ip, created_at FROM suspicious_activity ORDER BY created_at DESC LIMIT 200',
    );
    return res.json({ items: r.rows });
  } catch (e) {
    return serverError(res, e, 'admin/suspicious');
  }
});

// ---- Публичные эндпоинты-заглушки для лаунчера (без авторизации) ----
// Формат совместим и с плоским, и с data-обёрнутым ответом:
// клиент читает data.data.version || data.version.
const CLIENT_VERSION = process.env.CLIENT_VERSION || '1.0.0';
app.get('/api/public/launcher/client-version', (req, res) => {
  res.json({ version: CLIENT_VERSION, data: { version: CLIENT_VERSION } });
});

app.get('/api/public/launcher/game-last-update', (req, res) => {
  const body = { last_update: null, updated_at: null, gameLastUpdate: null };
  res.json({ ...body, data: { ...body } });
});

// Dev-паритет с продом: манифест клиента для лаунчера.
// Прод (Render) отдаёт реальные URL на зашифрованные jar;
// локально — заглушка из env CLIENT_JAR_URL / FABRIC_API_JAR_URL,
// чтобы `haron:launch-start` не падал с "Не удалось получить манифест клиента".
app.get('/api/client/version', (req, res) => {
  const clientUrl = process.env.CLIENT_JAR_URL || '';
  const fabricApiUrl = process.env.FABRIC_API_JAR_URL || '';
  if (!clientUrl) return res.status(404).json({ error: 'Манифест клиента не настроен (CLIENT_JAR_URL)' });
  const body = {
    version: CLIENT_VERSION,
    client: { url: clientUrl, filename: 'haron-enc.jar' },
    ...(fabricApiUrl ? { fabric_api: { url: fabricApiUrl, filename: 'fabric-api-enc.jar' } } : {}),
  };
  return res.json(body);
});

app.get('/api/public/launcher/updates', (req, res) => {
  res.json({ updates: [] });
});

app.get('/api/public/launcher/news', (req, res) => {
  res.json({ news: [] });
});

// ---------------------------------------------------------------------------
// Профиль, друзья, настройки (для сайта).
// ---------------------------------------------------------------------------

app.get('/api/profile', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT display_name, bio, avatar_url, cover_url, status, country, last_username_change FROM user_profiles WHERE user_id = $1',
      [req.user.id],
    );
    const p = r.rows[0] || {};
    const u = await pool.query('SELECT username FROM public.users WHERE tg_id = $1', [req.user.id]);
    return res.json({
      username: u.rows[0]?.username || '',
      display_name: p.display_name || '',
      bio: p.bio || '',
      avatar_url: p.avatar_url || '',
      cover_url: p.cover_url || '',
      status: p.status || 'В сети',
      country: p.country || '',
      last_username_change: p.last_username_change || null,
    });
  } catch (e) {
    return serverError(res, e, 'profile/get');
  }
});

app.put('/api/profile', authenticateToken, async (req, res) => {
  try {
    const { display_name, bio, avatar_url, cover_url, status, country, username } = req.body || {};
    const u = await pool.query('SELECT username FROM public.users WHERE tg_id = $1', [req.user.id]);
    const currentUsername = u.rows[0]?.username || '';

    if (username && username !== currentUsername) {
      const clean = String(username).trim().replace(/^@/, '').toUpperCase();
      if (!/^[A-Z0-9_]{3,20}$/.test(clean)) {
        return res.status(400).json({ error: 'Username: 3–20 символов, латиница, цифры и _' });
      }
      const p = await pool.query('SELECT last_username_change FROM user_profiles WHERE user_id = $1', [req.user.id]);
      const lastChange = p.rows[0]?.last_username_change;
      if (lastChange && Date.now() - new Date(lastChange).getTime() < 30 * 86400000) {
        const daysLeft = 30 - Math.floor((Date.now() - new Date(lastChange).getTime()) / 86400000);
        return res.status(429).json({ error: `Username можно менять раз в 30 дней (осталось ${daysLeft} дн.)` });
      }
      const taken = await pool.query(
        'SELECT 1 FROM public.users WHERE lower(username) = lower($1) AND tg_id != $2 LIMIT 1',
        [clean, req.user.id],
      );
      if (taken.rows[0]) return res.status(409).json({ error: 'Такой username уже занят' });
      await pool.query('UPDATE public.users SET username = $1 WHERE tg_id = $2', [clean, req.user.id]);
      await pool.query(
        `INSERT INTO user_profiles (user_id, last_username_change) VALUES ($1, NOW())
         ON CONFLICT (user_id) DO UPDATE SET last_username_change = NOW()`,
        [req.user.id],
      );
    }

    await pool.query(
      `INSERT INTO user_profiles (user_id, display_name, bio, avatar_url, cover_url, status, country)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (user_id) DO UPDATE SET
         display_name = COALESCE($2, user_profiles.display_name),
         bio = COALESCE($3, user_profiles.bio),
         avatar_url = COALESCE($4, user_profiles.avatar_url),
         cover_url = COALESCE($5, user_profiles.cover_url),
         status = COALESCE($6, user_profiles.status),
         country = COALESCE($7, user_profiles.country)`,
      [req.user.id, display_name ?? null, bio ?? null, avatar_url ?? null, cover_url ?? null, status ?? null, country ?? null],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'profile/put');
  }
});

app.get('/api/users/search', authenticateToken, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().replace(/^@/, '').toUpperCase();
    if (!q || q.length < 2) return res.json({ users: [] });
    const r = await pool.query(
      `SELECT u.tg_id, u.username, p.display_name, p.avatar_url, p.status
       FROM public.users u
       LEFT JOIN user_profiles p ON p.user_id = u.tg_id
       WHERE upper(u.username) LIKE $1 OR upper(p.display_name) LIKE $1
       AND u.tg_id != $2
       LIMIT 20`,
      ['%' + q + '%', req.user.id],
    );
    return res.json({
      users: r.rows.map(row => ({
        user_id: row.tg_id,
        username: row.username,
        display_name: row.display_name || row.username,
        avatar_url: row.avatar_url || '',
        status: row.status || 'Оффлайн',
      })),
    });
  } catch (e) {
    return serverError(res, e, 'users/search');
  }
});

app.post('/api/friends/request', authenticateToken, async (req, res) => {
  try {
    const { username } = req.body || {};
    const target = String(username || '').trim().replace(/^@/, '');
    if (!target) return res.status(400).json({ error: 'Укажи username' });

    const targetUser = await pool.query(
      'SELECT tg_id, username FROM public.users WHERE upper(username) = upper($1) AND tg_id != $2 LIMIT 1',
      [target, req.user.id],
    );
    if (!targetUser.rows[0]) return res.status(404).json({ error: 'Пользователь не найден' });
    const targetId = targetUser.rows[0].tg_id;

    const existing = await pool.query(
      'SELECT 1 FROM friendships WHERE (user_id = $1 AND friend_id = $2) OR (user_id = $2 AND friend_id = $1) LIMIT 1',
      [req.user.id, targetId],
    );
    if (existing.rows[0]) return res.status(409).json({ error: 'Уже в друзьях' });

    const pendingReq = await pool.query(
      "SELECT id, from_user_id FROM friend_requests WHERE status = 'pending' AND ((from_user_id = $1 AND to_user_id = $2) OR (from_user_id = $2 AND to_user_id = $1)) LIMIT 1",
      [req.user.id, targetId],
    );
    if (pendingReq.rows[0]) {
      if (pendingReq.rows[0].from_user_id === req.user.id) {
        return res.status(409).json({ error: 'Заявка уже отправлена' });
      }
      await pool.query("UPDATE friend_requests SET status = 'accepted' WHERE id = $1", [pendingReq.rows[0].id]);
      await pool.query(
        'INSERT INTO friendships (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING',
        [req.user.id, targetId],
      );
      return res.json({ ok: true, message: 'Заявка принята (встречный запрос)' });
    }

    await pool.query(
      'INSERT INTO friend_requests (from_user_id, to_user_id, status) VALUES ($1, $2, $3)',
      [req.user.id, targetId, 'pending'],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'friends/request');
  }
});

app.get('/api/friends/requests/incoming', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT fr.id, fr.from_user_id, u.username, p.display_name, p.avatar_url
       FROM friend_requests fr
       JOIN public.users u ON u.tg_id = fr.from_user_id
       LEFT JOIN user_profiles p ON p.user_id = fr.from_user_id
       WHERE fr.to_user_id = $1 AND fr.status = 'pending'
       ORDER BY fr.created_at DESC`,
      [req.user.id],
    );
    return res.json({
      requests: r.rows.map(row => ({
        id: row.id,
        user_id: row.from_user_id,
        username: row.username,
        display_name: row.display_name || row.username,
        avatar_url: row.avatar_url || '',
      })),
    });
  } catch (e) {
    return serverError(res, e, 'friends/incoming');
  }
});

app.get('/api/friends/requests/outgoing', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT fr.id, fr.to_user_id, u.username, p.display_name, p.avatar_url
       FROM friend_requests fr
       JOIN public.users u ON u.tg_id = fr.to_user_id
       LEFT JOIN user_profiles p ON p.user_id = fr.to_user_id
       WHERE fr.from_user_id = $1 AND fr.status = 'pending'
       ORDER BY fr.created_at DESC`,
      [req.user.id],
    );
    return res.json({
      requests: r.rows.map(row => ({
        id: row.id,
        user_id: row.to_user_id,
        username: row.username,
        display_name: row.display_name || row.username,
        avatar_url: row.avatar_url || '',
      })),
    });
  } catch (e) {
    return serverError(res, e, 'friends/outgoing');
  }
});

app.post('/api/friends/request/:id/accept', authenticateToken, async (req, res) => {
  try {
    const reqId = Number(req.params.id);
    const r = await pool.query(
      "SELECT * FROM friend_requests WHERE id = $1 AND to_user_id = $2 AND status = 'pending'",
      [reqId, req.user.id],
    );
    if (!r.rows[0]) return res.status(404).json({ error: 'Заявка не найдена' });
    const fromId = r.rows[0].from_user_id;

    await pool.query("UPDATE friend_requests SET status = 'accepted' WHERE id = $1", [reqId]);
    await pool.query(
      'INSERT INTO friendships (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING',
      [req.user.id, fromId],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'friends/accept');
  }
});

app.post('/api/friends/request/:id/decline', authenticateToken, async (req, res) => {
  try {
    const reqId = Number(req.params.id);
    await pool.query(
      "DELETE FROM friend_requests WHERE id = $1 AND to_user_id = $2 AND status = 'pending'",
      [reqId, req.user.id],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'friends/decline');
  }
});

app.get('/api/friends', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.tg_id, u.username, p.display_name, p.avatar_url, p.status
       FROM friendships f
       JOIN public.users u ON u.tg_id = f.friend_id
       LEFT JOIN user_profiles p ON p.user_id = f.friend_id
       WHERE f.user_id = $1
       ORDER BY f.created_at DESC`,
      [req.user.id],
    );
    return res.json({
      friends: r.rows.map(row => ({
        user_id: row.tg_id,
        username: row.username,
        display_name: row.display_name || row.username,
        avatar_url: row.avatar_url || '',
        status: row.status || 'Оффлайн',
      })),
    });
  } catch (e) {
    return serverError(res, e, 'friends/list');
  }
});

app.delete('/api/friends/:id', authenticateToken, async (req, res) => {
  try {
    const friendId = Number(req.params.id);
    await pool.query(
      'DELETE FROM friendships WHERE (user_id = $1 AND friend_id = $2) OR (user_id = $2 AND friend_id = $1)',
      [req.user.id, friendId],
    );
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'friends/remove');
  }
});

app.get('/api/settings', authenticateToken, async (req, res) => {
  try {
    const r = await pool.query('SELECT key, value FROM user_settings WHERE user_id = $1', [req.user.id]);
    const settings = {};
    r.rows.forEach(row => { settings[row.key] = row.value; });
    return res.json({ settings });
  } catch (e) {
    return serverError(res, e, 'settings/get');
  }
});

app.put('/api/settings', authenticateToken, async (req, res) => {
  try {
    const entries = Object.entries(req.body.settings || {});
    for (const [key, value] of entries) {
      await pool.query(
        `INSERT INTO user_settings (user_id, key, value) VALUES ($1, $2, $3)
         ON CONFLICT (user_id, key) DO UPDATE SET value = $3`,
        [req.user.id, String(key), String(value)],
      );
    }
    return res.json({ ok: true });
  } catch (e) {
    return serverError(res, e, 'settings/put');
  }
});

// Публичный сайт (лендинг + кабинет) раздаётся с этого же сервера.
app.use(express.static(path.join(__dirname, 'site')));

app.use((req, res) => res.status(404).json({ error: 'Не найдено' }));

async function ensureAccountSchema() {
  await pool.query(`
    CREATE SEQUENCE IF NOT EXISTS site_user_id_seq START 900000000001;
    ALTER TABLE public.users ADD COLUMN IF NOT EXISTS sub_plan TEXT;
    ALTER TABLE public.users ADD COLUMN IF NOT EXISTS sub_started TIMESTAMPTZ;
    ALTER TABLE public.users ADD COLUMN IF NOT EXISTS sub_expires TIMESTAMPTZ;
    ALTER TABLE public.users ADD COLUMN IF NOT EXISTS beta BOOLEAN DEFAULT FALSE;
    CREATE INDEX IF NOT EXISTS idx_users_username_lower ON public.users (lower(username));
    CREATE TABLE IF NOT EXISTS activation_keys (
      key TEXT PRIMARY KEY,
      plan TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      used_by BIGINT,
      used_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS idx_activation_keys_used_by ON activation_keys (used_by);
    CREATE TABLE IF NOT EXISTS user_profiles (
      user_id BIGINT PRIMARY KEY REFERENCES public.users(tg_id) ON DELETE CASCADE,
      display_name TEXT,
      bio TEXT DEFAULT '',
      avatar_url TEXT DEFAULT '',
      cover_url TEXT DEFAULT '',
      status TEXT DEFAULT 'В сети',
      country TEXT DEFAULT '',
      last_username_change TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS friendships (
      user_id BIGINT NOT NULL REFERENCES public.users(tg_id) ON DELETE CASCADE,
      friend_id BIGINT NOT NULL REFERENCES public.users(tg_id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY (user_id, friend_id)
    );
    CREATE TABLE IF NOT EXISTS friend_requests (
      id SERIAL PRIMARY KEY,
      from_user_id BIGINT NOT NULL REFERENCES public.users(tg_id) ON DELETE CASCADE,
      to_user_id BIGINT NOT NULL REFERENCES public.users(tg_id) ON DELETE CASCADE,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(from_user_id, to_user_id)
    );
    CREATE TABLE IF NOT EXISTS user_settings (
      user_id BIGINT NOT NULL REFERENCES public.users(tg_id) ON DELETE CASCADE,
      key TEXT NOT NULL,
      value TEXT DEFAULT '',
      PRIMARY KEY (user_id, key)
    );
  `);
}

ensureAccountSchema()
  .then(() => {
    app.listen(PORT, () => {
      console.log('Server started on port ' + PORT);
    });
  })
  .catch((e) => {
    console.error('[api] schema init failed:', e && e.message ? e.message : e);
    process.exit(1);
  });
