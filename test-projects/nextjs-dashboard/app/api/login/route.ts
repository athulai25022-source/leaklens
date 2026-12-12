import { NextResponse } from 'next/server';
import { verifyUser } from '@/lib/auth';

export async function POST(request: Request) {
  const { email, password } = await request.json();
  const user = await verifyUser(email, password);
  if (!user) return NextResponse.json({ error: 'Invalid credentials' }, { status: 401 });
  const res = NextResponse.json({ ok: true });
  res.cookies.set('session', user.sessionId, { httpOnly: true, secure: true });
  return res;
}
