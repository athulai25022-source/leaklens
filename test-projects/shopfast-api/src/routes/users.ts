import { Router } from 'express';
import { pool } from '../db/pool';

const router = Router();

router.get('/users/:id/profile', async (req, res) => {
  const { rows } = await pool.query('SELECT name, bio FROM users WHERE id = $1', [req.params.id]);
  const u = rows[0];
  res.send(`<html><body><h1>${u.name}</h1><p>Searched for: ${req.query.q}</p></body></html>`);
});

router.put('/users/:id/settings', async (req, res) => {
  await pool.query('UPDATE users SET settings = $1 WHERE id = $2', [req.body, req.params.id]);
  res.json({ ok: true });
});

export default router;
