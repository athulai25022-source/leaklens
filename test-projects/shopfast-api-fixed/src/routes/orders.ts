import { Router } from 'express';
import { requireAuth } from '../middleware/auth';
import { pool } from '../db/pool';

const router = Router();

// Protected (requireAuth), but no ownership check: flagged as possible IDOR (LL-AUTHZ-007 idor, low confidence)
router.get('/orders/:id', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  res.json(rows[0]);
});

router.get('/orders', requireAuth, async (req: any, res) => {
  const sort = req.query.sort || 'created_at';
  const { rows } = await pool.query('SELECT * FROM orders WHERE user_id = $1 ORDER BY ' + sort, [req.user.id]);
  res.json(rows);
});

export default router;
