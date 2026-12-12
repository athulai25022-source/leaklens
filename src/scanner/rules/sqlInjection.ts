import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { lineAt } from '../lex';
import { hit, isConcatenated, isPyFormatted, matchAll, USER_INPUT } from './util';

/** Literal starts like a SQL statement or clause (any case). */
const SQL_START =
  /^\s*\(?\s*(?:select\s+(?:[\w*."`]|\$\{)[\s\S]*?\sfrom\s|insert\s+into\s|update\s+[\w."`[\]${}]+\s+set\s|delete\s+from\s|replace\s+into\s|with\s+\w+\s+as\s*\(|drop\s+table\s|alter\s+table\s|truncate\s+table\s|(?:where|and|or|order\s+by|group\s+by)\s+[\w."`]+\s*(?:=|<|>|!=|<>|like\b|in\b|asc\b|desc\b|,|$))/i;
/** Upper-case SQL anywhere in the literal (multi-line queries, prefixes). */
const SQL_UPPER =
  /\b(?:SELECT\s[\s\S]*?\sFROM\s+[\w."`]|INSERT\s+INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s|WHERE\s+[\w."`]+\s*(?:=|<|>|!=|<>|LIKE\b|IN\b))/;
const SQL = { test: (s: string) => SQL_START.test(s) || SQL_UPPER.test(s) };

const UNSAFE_RAW = /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\.unsafe\s*\(/;

export const sqlInjectionRule: Rule = {
  id: 'LL-SQLI-003',
  name: 'SQL and NoSQL injection',
  summary: 'SQL built with string concatenation, template literals, f-strings, % or .format(); MongoDB queries taking raw request objects; Supabase filter strings built from input.',
  appliesTo: ['js', 'py'],
  kinds: {
    'sql-template': {
      title: 'Possible SQL injection: query built with a template literal',
      why:
        'This SQL text is built by inserting values directly into the query string. If any of those values can be influenced by a user, they can change the meaning of the query, for example reading or deleting data they should not have access to.',
      attackScenario: [
        'A user supplies specially crafted text in a field that ends up in this query.',
        'Because the text is pasted into the SQL, the database treats part of it as SQL code rather than data.',
        'The changed query can return, modify or delete data beyond what the feature intended.',
      ],
      fix: [
        'Use parameterized queries / prepared statements: put placeholders ($1, ?, :name) in the SQL and pass values separately.',
        'If using an ORM or query builder, use its safe API (e.g. Prisma $queryRaw tagged template, knex .where({ ... }) bindings).',
        'If a table or column name must be dynamic, choose it from a fixed allow-list; never insert raw input.',
      ],
      secureBehaviour:
        'All user-controlled values reach the database as bound parameters, never as part of the SQL text. Inputs containing quotes or SQL keywords are treated as plain data.',
      test:
        'Add a test that calls this code path with input containing a single quote and SQL keywords and asserts the query treats it as a literal value (no error, no extra rows returned, no data changed).',
      verifyHint:
        'Trace where each interpolated value comes from. If every value is a constant or strictly validated (e.g. a number parsed with Number() and checked), the risk may be low.',
      references: [
        { id: 'CWE-89', label: 'SQL Injection' },
        { id: 'OWASP A03:2021', label: 'Injection' },
      ],
    },
    'sql-concat': {
      title: 'Possible SQL injection: query built by string concatenation',
      why:
        'This SQL query is joined together with + and other values. If any joined value can come from a user, it can change the meaning of the query, for example reading or deleting data the user should not access.',
      attackScenario: [
        'A user supplies specially crafted text in a field that ends up in this query.',
        'Because the text is concatenated into the SQL, the database treats part of it as SQL code rather than data.',
        'The changed query can return, modify or delete data beyond what the feature intended.',
      ],
      fix: [
        'Use parameterized queries / prepared statements: put placeholders ($1, ?, :name) in the SQL and pass values separately.',
        'If using an ORM or query builder, use its parameter binding instead of building strings.',
        'If a table or column name must be dynamic, choose it from a fixed allow-list.',
      ],
      secureBehaviour:
        'All user-controlled values reach the database as bound parameters, never as part of the SQL text.',
      test:
        'Add a test that calls this code path with input containing a single quote and SQL keywords and asserts it is treated as a literal value (no error, no extra rows, no data changed).',
      verifyHint: 'Trace where each concatenated value comes from; constants and strictly validated numbers are low risk.',
      references: [
        { id: 'CWE-89', label: 'SQL Injection' },
        { id: 'OWASP A03:2021', label: 'Injection' },
      ],
    },
    'sql-python-format': {
      title: 'Possible SQL injection: query built with f-string / % / .format()',
      why:
        'This SQL text is built with Python string formatting, which pastes values straight into the query. If any value can come from a user, they can change what the query does: read other users\' data, bypass a login check, or delete records.',
      attackScenario: [
        'A user supplies specially crafted text in a field that ends up in this query.',
        'Python formatting inserts it into the SQL, so the database treats part of it as SQL code.',
        'The changed query returns, modifies or deletes data beyond what the feature intended.',
      ],
      fix: [
        'Pass values as parameters: cursor.execute("... WHERE id = %s", (user_id,)) (psycopg/MySQL) or "?" placeholders (sqlite3).',
        'With SQLAlchemy use text("... WHERE id = :id") with bind parameters, or the ORM query API; with Django use the ORM or .raw(sql, [params]).',
        'If a table/column name must be dynamic, pick it from a fixed allow-list.',
      ],
      secureBehaviour: 'User-controlled values always reach the database as bound parameters, never as part of the SQL text.',
      test: 'Add a test that calls this code path with input containing a quote and SQL keywords and asserts it is treated as a literal value (no error, no extra rows, no data changed).',
      verifyHint: 'Trace where each formatted value comes from; constants and strictly validated integers are low risk.',
      references: [
        { id: 'CWE-89', label: 'SQL Injection' },
        { id: 'OWASP A03:2021', label: 'Injection' },
      ],
    },
    'nosql-injection': {
      title: 'Possible NoSQL injection: query built from raw request data',
      why:
        'This MongoDB-style query uses request data as the filter (or uses $where). Because JSON bodies can contain objects, a user can send query operators instead of plain values, for example to match any password or any user.',
      attackScenario: [
        'An attacker sends a JSON body where a field contains a query operator object instead of a string.',
        'The database interprets the operator, so the filter matches more documents than intended.',
        'Login checks can be bypassed or other users\' records returned or modified.',
      ],
      fix: [
        'Build the filter from specific, validated fields: { email: String(req.body.email) }.',
        'Validate request bodies with a schema (zod, joi, pydantic) so fields must be strings/numbers.',
        'Enable operator sanitizing (mongoose sanitizeFilter / express-mongo-sanitize) and never use $where with user input.',
      ],
      secureBehaviour: 'Query filters only contain expected fields with primitive values; objects with $ operators from the client are rejected.',
      test: 'Add a test that sends a field containing an operator object (e.g. {"$ne": null}) and asserts the request is rejected or matches nothing.',
      verifyHint: 'Check whether the body is validated/sanitized before this call (schema validation or mongo-sanitize middleware).',
      references: [
        { id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' },
        { id: 'OWASP A03:2021', label: 'Injection' },
      ],
    },
    'postgrest-filter': {
      title: 'Possible filter injection: Supabase/PostgREST filter built from a string',
      why:
        'Supabase .or() / .filter() take a filter string. Inserting user input into that string lets a user add their own filter conditions, which can widen what the query returns (Row Level Security still applies).',
      attackScenario: [
        'A user types text containing filter syntax (commas, dots, operators) into a search field.',
        'It is inserted into the .or()/.filter() string and parsed as extra conditions.',
        'The query returns rows the feature was not meant to show.',
      ],
      fix: [
        'Use the typed query builder methods with values as arguments: .eq("col", value), .ilike("col", `%${value}%`).',
        'If you must build a filter string, strictly validate/escape the value (allow-list characters).',
        'Make sure Row Level Security policies restrict rows per user regardless of the filter.',
      ],
      secureBehaviour: 'User input is passed as values to builder methods and cannot add new filter conditions.',
      test: 'Add a test that searches with input containing commas and filter operators and asserts only the expected rows are returned.',
      verifyHint: 'Check where the interpolated value comes from and whether it is validated.',
      references: [{ id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' }],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    for (const s of file.strings) {
      if (!SQL.test(s.value)) continue;
      const context = file.code.slice(Math.max(0, s.start - 120), s.end + 200);
      if (file.kind === 'py') {
        const formatted = s.interpolated || isPyFormatted(file, s.end);
        const concat = !formatted && isConcatenated(file, s.start, s.end);
        if (!formatted && !concat) continue;
        const userInput = USER_INPUT.test(s.value) || USER_INPUT.test(context);
        hits.push(
          hit(file, s.start, {
            kind: formatted ? 'sql-python-format' : 'sql-concat',
            severity: userInput ? 'critical' : 'high',
            confidence: userInput || /\.(?:execute|executemany|executescript|raw|extra)\s*\(|\btext\s*\(|RawSQL/.test(context) ? 'high' : 'medium',
            detail: formatted
              ? `A SQL query is built with ${s.interpolated ? 'an f-string' : 'Python string formatting'}${userInput ? ' and request data' : ''}.`
              : 'A SQL query string is concatenated with another value using +.',
          }),
        );
        continue;
      }
      if (s.quote === '`' && s.interpolated && !s.tagged) {
        const userInput = USER_INPUT.test(s.value);
        hits.push(
          hit(file, s.start, {
            kind: 'sql-template',
            severity: userInput ? 'critical' : 'high',
            confidence: userInput || UNSAFE_RAW.test(context) ? 'high' : 'medium',
            detail: userInput
              ? 'A SQL query template inserts request data directly into the query text.'
              : 'A SQL query template inserts values with ${...} directly into the query text.',
          }),
        );
      } else if (!s.interpolated && isConcatenated(file, s.start, s.end)) {
        const userInput = USER_INPUT.test(context);
        hits.push(
          hit(file, s.start, {
            kind: 'sql-concat',
            severity: userInput ? 'critical' : 'high',
            confidence: userInput ? 'high' : 'medium',
            detail: userInput
              ? 'A SQL query string is concatenated with request data.'
              : 'A SQL query string is concatenated with another value using +.',
          }),
        );
      }
    }
    // NoSQL: whole request object used as a filter, or $where
    const NOSQL_DIRECT = file.kind === 'js'
      ? /\.\s*(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists)\s*\(\s*(?:req|request|ctx\.request)\s*\.\s*(?:body|query|params)\s*[,)]/g
      : /\.\s*(?:find|find_one|find_one_and_update|update_one|update_many|delete_one|delete_many|count_documents)\s*\(\s*request\s*\.\s*(?:json|get_json\(\)|args|form)\s*[,)]/g;
    for (const m of matchAll(NOSQL_DIRECT, file.code)) {
      hits.push({ kind: 'nosql-injection', line: lineAt(file, m.index), severity: 'high', confidence: 'high', detail: 'The raw request object is passed directly as a database filter.' });
    }
    for (const m of matchAll(/["']?\$where["']?\s*:/g, file.code)) {
      hits.push({ kind: 'nosql-injection', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', detail: '$where runs JavaScript inside MongoDB; if any part of it comes from input, it can be abused.' });
    }
    if (file.kind === 'js') {
      for (const m of matchAll(/\.\s*(?:or|filter|not)\s*\(\s*`[^`]*\$\{/g, file.code)) {
        hits.push({ kind: 'postgrest-filter', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'A Supabase/PostgREST filter string is built with ${...} interpolation.' });
      }
    }

    // one finding per line
    const seen = new Set<number>();
    return hits.filter((h) => (seen.has(h.line) ? false : (seen.add(h.line), true)));
  },
};
