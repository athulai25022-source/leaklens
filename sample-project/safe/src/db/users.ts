import { db, sql } from './client';

export async function findUserByEmail(req: any) {
  return db.query('SELECT * FROM users WHERE email = $1', [req.query.email]);
}

export async function deleteOrder(orderId: string) {
  return db.execute(sql`DELETE FROM orders WHERE id = ${orderId}`);
}

// Not SQL: a normal message that happens to include the word "select"
export const help = `Please select ${'an option'} from the menu`;
