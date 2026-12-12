import { Router } from 'express';
import { pool } from '../db/pool';
import { requireAuth, requireAdmin } from '../middleware/auth';

const router = Router();
router.use(requireAuth, requireAdmin);

router.get('/admin/users', async (req, res) => {
  const { rows } = await pool.query('SELECT id, email, role FROM users');
  res.json(rows);
});

router.post('/admin/users/:id/role', async (req, res) => {
  await pool.query('UPDATE users SET role = $1 WHERE id = $2', [req.body.role, req.params.id]);
  res.json({ ok: true });
});

router.delete('/admin/orders/:id', async (req, res) => {
  await pool.query('DELETE FROM orders WHERE id = $1', [req.params.id]);
  res.sendStatus(204);
});

router.get('/admin/export', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM customers');
  res.json(rows);
});

export default router;
