import { execSync } from 'child_process';

export function backupDatabase(req: any) {
  // NEW issue introduced while "fixing" things
  execSync(`pg_dump ${req.query.db} > /tmp/backup.sql`);
}
