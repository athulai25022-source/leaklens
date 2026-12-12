import express from 'express';
import { db } from '../db/client';
import { requireAuth, requireAdmin } from '../middleware/auth';

const router = express.Router();

router.get('/admin/users', requireAuth, requireAdmin, async (req, res) => {
  res.json(await db.users.findMany());
});

router.delete('/admin/users/:id', requireAuth, requireAdmin, async (req, res) => {
  await db.users.delete({ where: { id: req.params.id } });
  res.sendStatus(204);
});

export default router;
