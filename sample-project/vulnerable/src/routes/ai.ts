// Rule 2: costly AI + upload endpoints with no rate limit
import express from 'express';
import multer from 'multer';
import OpenAI from 'openai';

const router = express.Router();
const openai = new OpenAI();
const upload = multer({ dest: 'uploads/' });

router.post('/api/chat', async (req, res) => {
  const out = await openai.chat.completions.create({ model: 'gpt-4o', messages: req.body.messages });
  res.json(out);
});

router.post('/api/avatar', upload.single('file'), (req, res) => res.json({ ok: true }));

export default router;
