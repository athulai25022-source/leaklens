// Rule 2: login route with no rate limiting
import express from 'express';
import { verifyPassword, issueJwt, findUser } from '../services/auth';

const router = express.Router();

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await findUser(email);
  if (!user || !(await verifyPassword(password, user.hash))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  return res.json({ token: issueJwt(user.id) });
});

export default router;
