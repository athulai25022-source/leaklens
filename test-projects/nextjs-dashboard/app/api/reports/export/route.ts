import { db } from '@/lib/db';

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const from = searchParams.get('from');
  const rows = await db.$queryRawUnsafe(`SELECT * FROM reports WHERE created_at > '${from}'`);
  return Response.json(rows);
}
