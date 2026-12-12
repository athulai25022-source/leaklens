// Rule 10: unvalidated input in URLs, paths, redirects and records
import express from 'express';
import fs from 'fs';
import { db } from '../db/client';

const router = express.Router();

router.get('/preview', async (req, res) => {
  const page = await fetch(req.query.url as string);
  res.send(await page.text());
});

router.get('/files', (req, res) => {
  res.send(fs.readFileSync('uploads/' + req.query.name));
});

router.get('/go', (req, res) => res.redirect(req.query.next as string));

router.post('/me', async (req, res) => {
  await db.users.update(req.body);
  res.sendStatus(204);
});

export default router;
