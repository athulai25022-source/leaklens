// Rule 2: costly AI + upload endpoints with per-route limits
import express from 'express';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import OpenAI from 'openai';

const router = express.Router();
const openai = new OpenAI();
const aiLimiter = rateLimit({ windowMs: 60_000, limit: 10 });
const upload = multer({ dest: 'uploads/', limits: { fileSize: 2_000_000, files: 1 } });

router.post('/api/chat', aiLimiter, async (req, res) => {
  const out = await openai.chat.completions.create({ model: 'gpt-4o', max_tokens: 500, messages: req.body.messages });
  res.json(out);
});

router.post('/api/avatar', aiLimiter, upload.single('file'), (req, res) => res.json({ ok: true }));

export default router;
