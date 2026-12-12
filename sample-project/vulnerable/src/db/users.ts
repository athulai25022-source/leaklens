// Rule 3: SQL built by string joining / template literals
import { db } from './client';

export async function findUserByEmail(req: any) {
  return db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
}

export async function deleteOrder(orderId: string) {
  return db.query("DELETE FROM orders WHERE id = " + orderId);
}
