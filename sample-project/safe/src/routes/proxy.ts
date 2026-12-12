// Rule 10: input validated before reaching URLs, paths, redirects and records
import express from 'express';
import fs from 'fs';
import path from 'path';
import { db } from '../db/client';

const router = express.Router();
const PREVIEW_HOSTS = new Set(['example.com']);

router.get('/preview', async (req, res) => {
  const target = new URL(String(req.query.url));
  if (target.protocol !== 'https:' || !PREVIEW_HOSTS.has(target.hostname)) return res.sendStatus(400);
  const page = await fetch(target);
  res.json({ status: page.status });
});

router.get('/files', (req, res) => {
  const name = path.basename(String(req.query.name));
  res.sendFile(name, { root: 'uploads' });
});

router.get('/go', (req, res) => {
  const next = String(req.query.next);
  res.redirect(next.startsWith('/') && !next.startsWith('//') ? next : '/');
});

router.post('/me', async (req: any, res) => {
  const { displayName } = req.body;
  await db.users.update({ where: { id: req.user.id }, data: { displayName: String(displayName) } });
  res.sendStatus(204);
});

export default router;
