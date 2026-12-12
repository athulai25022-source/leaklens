import { pool } from './pool';

export async function findUserByEmail(email: string) {
  const { rows } = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
  return rows[0];
}

export async function searchProducts(term: string, category: string) {
  const sql = 'SELECT id, name, price FROM products WHERE name ILIKE $1 AND category = $2';
  return (await pool.query(sql, [`%${term}%`, category])).rows;
}

export async function getProduct(id: number) {
  return (await pool.query('SELECT * FROM products WHERE id = $1', [id])).rows[0];
}
