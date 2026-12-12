// Rule 8: JWT / token handling
import jwt from 'jsonwebtoken';

export function issueToken(userId: string) {
  return jwt.sign({ sub: userId }, 'secret');
}

export function currentUser(req: any) {
  const token = req.headers.authorization?.split(' ')[1];
  return jwt.decode(token);
}

export function rememberLogin(token: string, refreshToken: string) {
  localStorage.setItem('accessToken', token);
  localStorage.setItem('refreshToken', refreshToken);
}

export const resetCode = () => Math.floor(Math.random() * 1e6).toString(); // reset token for email
