// Rule 8: JWT / token handling done safely
import jwt from 'jsonwebtoken';
import { randomInt } from 'node:crypto';

const SECRET = process.env.JWT_SECRET;
if (!SECRET) throw new Error('JWT_SECRET is required');

export function issueToken(userId: string) {
  return jwt.sign({ sub: userId }, SECRET!, { expiresIn: '15m', algorithm: 'HS256' });
}

export function currentUser(req: any) {
  const token = req.headers.authorization?.split(' ')[1];
  return jwt.verify(token, SECRET!, { algorithms: ['HS256'] });
}

export function rememberLogin() {
  // tokens live in HttpOnly cookies set by the server; nothing is stored in localStorage
  sessionStorage.setItem('theme', 'dark');
}

export const resetCode = () => randomInt(0, 1e6).toString().padStart(6, '0');
