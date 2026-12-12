import express from 'express';
import rateLimit from 'express-rate-limit';
import { verifyPassword, issueJwt, findUser } from '../services/auth';

const router = express.Router();
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 });

router.post('/login', loginLimiter, async (req, res) => {
  const { email, password } = req.body;
  const user = await findUser(email);
  if (!user || !(await verifyPassword(password, user.hash))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  return res.json({ token: issueJwt(user.id) });
});

export default router;
