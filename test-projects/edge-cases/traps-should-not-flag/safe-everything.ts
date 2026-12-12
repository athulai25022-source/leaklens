import express from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { execFile } from 'child_process';
import { sql } from './db';
import { requireAuth, requireAdmin } from './auth';

// eval(req.body.code)  <- only in a comment
/* db.query(`SELECT * FROM users WHERE id = ${req.params.id}`) */

const app = express();
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
const limiter = rateLimit({ windowMs: 60_000, limit: 5 });

const apiKey = process.env.API_KEY;
const password = process.env.DB_PASSWORD ?? '';
const passwordMinLength = 12;
const tokenUrl = 'https://auth.example.com/oauth/token';
const secretName = 'prod/db/password';
const placeholder = { apiKey: 'your-api-key-here', token: 'xxxxxxxxxxxx', password: 'changeme' };

const re = /^(\d+)-(\w+)$/;
const parts = re.exec('12-abc');

app.post('/login', limiter, (req, res) => res.json({ ok: true }));
app.get('/admin/stats', requireAuth, requireAdmin, (req, res) => res.json({}));

app.get('/products', async (req, res) => {
  const rows = await sql`SELECT * FROM products WHERE category = ${req.query.cat}`;
  res.json(rows);
});

app.post('/thumb', (req, res) => {
  execFile('convert', [String(req.body.file), 'out.png'], () => res.end());
});

app.post('/session', (req, res) => {
  res.cookie('session', 'abc', { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ message: `Please select ${'an item'} from the list` });
});

export function clear(el: HTMLElement) {
  el.innerHTML = '';
  el.textContent = String(parts);
}
