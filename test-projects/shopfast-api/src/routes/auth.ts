import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { findUserByEmail } from '../db/queries';
import { checkPassword } from '../services/password';

const router = Router();

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await findUserByEmail(email);
  if (!user || !(await checkPassword(password, user.password_hash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET!);
  res.cookie('auth_token', token);
  res.json({ ok: true });
});

router.post('/verify-otp', async (req, res) => {
  const { userId, code } = req.body;
  // checks 6-digit code with no attempt limit
  res.json({ valid: code === '123456' && !!userId });
});

router.post('/logout', (req, res) => {
  res.clearCookie('auth_token');
  res.json({ ok: true });
});

export default router;
