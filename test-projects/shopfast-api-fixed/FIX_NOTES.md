Partially fixed copy of shopfast-api, for testing LeakLens rescan:
- FIXED: keys.ts secrets -> env, login + OTP rate limiting, admin routes protected,
  queries.ts parameterized, CORS allow-list, error stack hidden, eval removed.
- STILL PRESENT: exec() and spawn shell:true in files.ts, ORDER BY concat in orders.ts, XSS + no auth in users.ts,
  new Function/string setTimeout in utils/rules.ts, rejectUnauthorized:false in db/pool.ts, secret + debug in config/default.json.
- NEW: src/utils/backup.ts introduces a new command injection.
- REMOVED: .env deleted from the upload (findings show as "file not in rescan").
