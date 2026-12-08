'use strict';

// Читает .env (DATABASE_URL). Содержимое .env нигде не логируется.
require('dotenv').config();

const { Pool } = require('pg');

if (!process.env.DATABASE_URL) {
  console.error('[db] DATABASE_URL is not set — проверь файл .env в корне проекта');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Neon требует SSL
  ssl: { rejectUnauthorized: false },
});

// Чтобы падение простаивающего клиента не роняло весь процесс
pool.on('error', (err) => {
  console.error('[db] pool idle client error:', err && err.message ? err.message : err);
});

async function query(text, params) {
  return pool.query(text, params);
}

async function testConnection() {
  await pool.query('SELECT 1');
  console.log('DB connected');
}

// Проверка при старте модуля — ошибка только логируется, процесс не падает
testConnection().catch((e) => {
  console.error('[db] connection test failed:', e && e.message ? e.message : e);
});

module.exports = { pool, query, testConnection };
