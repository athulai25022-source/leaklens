import { Router } from 'express';
import { exec, spawn } from 'child_process';

const router = Router();

router.post('/files/convert', (req, res) => {
  const { filename, format } = req.body;
  exec(`convert ./uploads/${filename} ./converted/out.${format}`, (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ ok: true, stdout });
  });
});

router.post('/files/archive', (req, res) => {
  const proc = spawn('tar', ['-czf', 'backup.tgz', req.body.folder], { shell: true });
  proc.on('close', (code) => res.json({ code }));
});

router.post('/files/calc', (req, res) => {
  // "pricing formula" feature
  const total = Number(req.body.subtotal) * 1.2;
  res.json({ total });
});

export default router;
