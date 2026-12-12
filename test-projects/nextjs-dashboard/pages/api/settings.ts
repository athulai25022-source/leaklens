import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '../../lib/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const settings = await db.settings.update({ where: { id: 1 }, data: req.body });
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.status(200).json(settings);
}
