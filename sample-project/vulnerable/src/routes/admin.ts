// Rule 7: sensitive routes with no visible authentication
import express from 'express';
import { db } from '../db/client';

const router = express.Router();

router.get('/admin/users', async (req, res) => {
  res.json(await db.users.findMany());
});

router.delete('/admin/users/:id', async (req, res) => {
  await db.users.delete({ where: { id: req.params.id } });
  res.sendStatus(204);
});

export default router;
