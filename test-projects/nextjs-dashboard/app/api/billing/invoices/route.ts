// SAFE: checks the session before returning data
import { getServerSession } from 'next-auth';
import { db } from '@/lib/db';

export async function GET() {
  const session = await getServerSession();
  if (!session) return new Response('Unauthorized', { status: 401 });
  const invoices = await db.$queryRaw`SELECT * FROM invoices WHERE user_id = ${session.user.id}`;
  return Response.json(invoices);
}
