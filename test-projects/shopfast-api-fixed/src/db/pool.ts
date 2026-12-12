import { Pool } from 'pg';
import https from 'https';

export const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export const insecureAgent = new https.Agent({ rejectUnauthorized: false });
