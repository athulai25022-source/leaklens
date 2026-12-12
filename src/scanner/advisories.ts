import type { Severity } from './types';
import type { Ecosystem } from './deps';

/**
 * Curated, offline advisory list bundled with LeakLens. LeakLens runs fully offline (no network),
 * so it cannot query live vulnerability databases. This list covers well-known, high-impact
 * advisories in packages that AI-built web apps commonly use. It is NOT complete: findings say so,
 * and the fix prompt asks the agent to run `npm audit` / `pip-audit` as well.
 */
export const ADVISORY_DATA_AS_OF = '2026-06';

export interface VersionRange {
  /** first affected version (inclusive); omitted = from the beginning */
  introduced?: string;
  /** first fixed version (exclusive upper bound); omitted = no fixed version */
  fixed?: string;
}

export interface Advisory {
  ecosystem: Ecosystem;
  name: string;
  id: string;
  severity: Severity;
  summary: string;
  ranges: VersionRange[];
}

const npm = (name: string, id: string, severity: Severity, summary: string, ranges: VersionRange[]): Advisory => ({ ecosystem: 'npm', name, id, severity, summary, ranges });
const py = (name: string, id: string, severity: Severity, summary: string, ranges: VersionRange[]): Advisory => ({ ecosystem: 'pypi', name, id, severity, summary, ranges });

export const ADVISORIES: Advisory[] = [
  // ---- npm ----
  npm('next', 'CVE-2025-29927', 'critical', 'Middleware can be bypassed with a crafted x-middleware-subrequest header, skipping auth checks done in middleware', [
    { introduced: '11.1.4', fixed: '12.3.5' }, { introduced: '13.0.0', fixed: '13.5.9' }, { introduced: '14.0.0', fixed: '14.2.25' }, { introduced: '15.0.0', fixed: '15.2.3' },
  ]),
  npm('next', 'CVE-2024-34351', 'high', 'Server-side request forgery in Server Actions via the Host header', [{ introduced: '13.4.0', fixed: '14.1.1' }]),
  npm('next', 'CVE-2024-46982', 'high', 'Cache poisoning of pages-router routes', [{ introduced: '13.5.1', fixed: '13.5.7' }, { introduced: '14.0.0', fixed: '14.2.10' }]),
  npm('lodash', 'CVE-2021-23337', 'high', 'Command injection through template(); prototype pollution in older versions', [{ fixed: '4.17.21' }]),
  npm('minimist', 'CVE-2021-44906', 'critical', 'Prototype pollution', [{ fixed: '0.2.4' }, { introduced: '1.0.0', fixed: '1.2.6' }]),
  npm('jsonwebtoken', 'CVE-2022-23540', 'high', 'Signature verification can be bypassed / insecure keys and algorithms accepted', [{ fixed: '9.0.0' }]),
  npm('axios', 'CVE-2020-28168', 'medium', 'Server-side request forgery via redirects to private addresses', [{ fixed: '0.21.1' }]),
  npm('axios', 'CVE-2023-45857', 'medium', 'XSRF-TOKEN cookie sent to third-party hosts', [{ introduced: '0.8.1', fixed: '0.28.0' }, { introduced: '1.0.0', fixed: '1.6.0' }]),
  npm('axios', 'CVE-2024-39338', 'high', 'Server-side request forgery when using path-relative URLs', [{ introduced: '1.3.2', fixed: '1.7.4' }]),
  npm('express', 'CVE-2024-29041', 'medium', 'Open redirect through malformed URLs in res.redirect / res.location', [{ fixed: '4.19.2' }]),
  npm('body-parser', 'CVE-2024-45590', 'high', 'Denial of service when URL encoding is enabled', [{ fixed: '1.20.3' }]),
  npm('node-fetch', 'CVE-2022-0235', 'high', 'Authorization / Cookie headers forwarded to a different host on redirect', [{ fixed: '2.6.7' }, { introduced: '3.0.0', fixed: '3.1.1' }]),
  npm('follow-redirects', 'CVE-2024-28849', 'medium', 'Proxy-Authorization header leaked across hosts on redirect', [{ fixed: '1.15.6' }]),
  npm('ws', 'CVE-2024-37890', 'high', 'Denial of service with many HTTP headers', [{ introduced: '7.0.0', fixed: '7.5.10' }, { introduced: '8.0.0', fixed: '8.17.1' }]),
  npm('semver', 'CVE-2022-25883', 'medium', 'Regular expression denial of service', [{ fixed: '5.7.2' }, { introduced: '6.0.0', fixed: '6.3.1' }, { introduced: '7.0.0', fixed: '7.5.2' }]),
  npm('ejs', 'CVE-2022-29078', 'critical', 'Server-side template injection leading to remote code execution', [{ fixed: '3.1.7' }]),
  npm('handlebars', 'CVE-2021-23369', 'critical', 'Remote code execution when compiling untrusted templates', [{ fixed: '4.7.7' }]),
  npm('marked', 'CVE-2022-21680', 'high', 'Regular expression denial of service', [{ fixed: '4.0.10' }]),
  npm('vm2', 'CVE-2023-37466', 'critical', 'Sandbox escape allowing code execution on the host; the project is discontinued with no fix', [{}]),
  npm('node-serialize', 'CVE-2017-5941', 'critical', 'Deserializing untrusted data executes code (no fixed version)', [{}]),
  npm('request', 'CVE-2023-28155', 'medium', 'Server-side request forgery via cross-protocol redirects; package deprecated, no fix', [{}]),
  npm('xml2js', 'CVE-2023-0842', 'medium', 'Prototype pollution', [{ fixed: '0.5.0' }]),
  npm('crypto-js', 'CVE-2023-46233', 'critical', 'PBKDF2 defaults are 1,000x weaker than the standard (SHA1, 1 iteration)', [{ fixed: '4.2.0' }]),
  npm('moment', 'CVE-2022-31129', 'high', 'Regular expression denial of service parsing long strings', [{ introduced: '2.18.0', fixed: '2.29.4' }]),
  npm('shell-quote', 'CVE-2021-42740', 'critical', 'Command injection through improperly escaped characters', [{ fixed: '1.7.3' }]),
  npm('mongoose', 'CVE-2023-3696', 'critical', 'Prototype pollution through update operations', [{ fixed: '5.13.20' }, { introduced: '6.0.0', fixed: '6.11.3' }, { introduced: '7.0.0', fixed: '7.3.4' }]),
  npm('sequelize', 'CVE-2023-22578', 'high', 'Improper escaping allows SQL injection in some query forms', [{ fixed: '6.29.0' }]),
  npm('dompurify', 'CVE-2024-45801', 'high', 'Sanitizer bypass through deep nesting / prototype pollution', [{ fixed: '2.5.4' }, { introduced: '3.0.0', fixed: '3.1.3' }]),
  npm('jquery', 'CVE-2020-11022', 'medium', 'Cross-site scripting when passing HTML from untrusted sources to DOM manipulation methods', [{ fixed: '3.5.0' }]),
  npm('tar', 'CVE-2024-28863', 'medium', 'Denial of service through deeply nested folders', [{ fixed: '6.2.1' }]),
  npm('cookie', 'CVE-2024-47764', 'low', 'Cookie name/path/domain accept out-of-bounds characters', [{ fixed: '0.7.0' }]),
  npm('next-auth', 'CVE-2023-48309', 'medium', 'A bad actor can create an empty/mock user session', [{ fixed: '4.24.5' }]),
  npm('@babel/traverse', 'CVE-2023-45133', 'critical', 'Arbitrary code execution when compiling crafted code', [{ fixed: '7.23.2' }]),
  npm('postcss', 'CVE-2023-44270', 'medium', 'Line return parsing error can inject CSS', [{ fixed: '8.4.31' }]),
  npm('multer', 'CVE-2025-47944', 'high', 'Denial of service through a malformed multipart upload', [{ fixed: '2.0.0' }]),

  // ---- PyPI ----
  py('django', 'EOL', 'high', 'Django versions before 4.2 no longer receive security fixes', [{ fixed: '4.2.0' }]),
  py('flask', 'CVE-2023-30861', 'high', 'Session cookie can be cached and served to other users behind some proxies', [{ fixed: '2.2.5' }, { introduced: '2.3.0', fixed: '2.3.2' }]),
  py('werkzeug', 'CVE-2024-34069', 'high', 'Debugger can be abused to run code if the debugger PIN is bypassed', [{ fixed: '3.0.3' }]),
  py('requests', 'CVE-2024-35195', 'medium', 'verify=False on the first request persists for later requests to the same host', [{ fixed: '2.32.0' }]),
  py('requests', 'CVE-2023-32681', 'medium', 'Proxy-Authorization header leaked to destination servers on redirect', [{ introduced: '2.3.0', fixed: '2.31.0' }]),
  py('pyyaml', 'CVE-2020-14343', 'critical', 'Arbitrary code execution when loading untrusted YAML with full_load / FullLoader', [{ fixed: '5.4' }]),
  py('jinja2', 'CVE-2024-34064', 'medium', 'Cross-site scripting through the xmlattr filter', [{ fixed: '3.1.4' }]),
  py('urllib3', 'CVE-2023-45803', 'medium', 'Request body not removed on 303 redirect', [{ fixed: '1.26.18' }, { introduced: '2.0.0', fixed: '2.0.7' }]),
  py('pillow', 'CVE-2024-28219', 'high', 'Buffer overflow in image handling', [{ fixed: '10.3.0' }]),
  py('pyjwt', 'CVE-2022-29217', 'high', 'Algorithm confusion when keys are not pinned to an algorithm', [{ fixed: '2.4.0' }]),
  py('python-jose', 'CVE-2024-33663', 'high', 'Algorithm confusion with ECDSA keys; library is poorly maintained', [{ fixed: '3.4.0' }]),
  py('python-multipart', 'CVE-2024-24762', 'high', 'Regular expression denial of service parsing Content-Type', [{ fixed: '0.0.7' }]),
  py('starlette', 'CVE-2024-47874', 'high', 'Denial of service through large multipart form fields', [{ fixed: '0.40.0' }]),
  py('gunicorn', 'CVE-2024-1135', 'high', 'HTTP request smuggling', [{ fixed: '22.0.0' }]),
  py('aiohttp', 'CVE-2024-23334', 'high', 'Path traversal when serving static files with follow_symlinks', [{ introduced: '1.0.5', fixed: '3.9.2' }]),
  py('pycrypto', 'CVE-2013-7459', 'high', 'Heap overflow; package unmaintained since 2013 (use pycryptodome or cryptography)', [{}]),
  py('cryptography', 'CVE-2024-26130', 'medium', 'Crash (denial of service) with mismatched PKCS#12 keys', [{ introduced: '38.0.0', fixed: '42.0.4' }]),
  py('paramiko', 'CVE-2023-48795', 'medium', 'Terrapin SSH prefix-truncation attack', [{ fixed: '3.4.0' }]),
  py('setuptools', 'CVE-2024-6345', 'high', 'Remote code execution through package_index download functions', [{ fixed: '70.0.0' }]),
];

/** Exact versions that were published by attackers (account takeover / malicious release). */
export const COMPROMISED_VERSIONS: { ecosystem: Ecosystem; name: string; versions: string[]; note: string }[] = [
  { ecosystem: 'npm', name: 'event-stream', versions: ['3.3.6'], note: 'shipped the malicious flatmap-stream dependency (2018)' },
  { ecosystem: 'npm', name: 'ua-parser-js', versions: ['0.7.29', '0.8.0', '1.0.0'], note: 'hijacked release installing a password stealer and crypto miner (2021)' },
  { ecosystem: 'npm', name: 'coa', versions: ['2.0.3', '2.0.4', '2.1.1', '2.1.3', '3.0.1', '3.1.3'], note: 'hijacked release with malware (2021)' },
  { ecosystem: 'npm', name: 'rc', versions: ['1.2.9', '1.3.9', '2.3.9'], note: 'hijacked release with malware (2021)' },
  { ecosystem: 'npm', name: 'colors', versions: ['1.4.1', '1.4.2', '1.4.44-liberty-2'], note: 'sabotaged by its maintainer, infinite loop (2022)' },
  { ecosystem: 'npm', name: 'faker', versions: ['6.6.6'], note: 'sabotaged by its maintainer (2022)' },
  { ecosystem: 'npm', name: 'node-ipc', versions: ['10.1.1', '10.1.2', '10.1.3'], note: 'protestware that overwrote files (2022)' },
  { ecosystem: 'npm', name: '@solana/web3.js', versions: ['1.95.6', '1.95.7'], note: 'compromised release stealing private keys (2024)' },
  { ecosystem: 'npm', name: 'eslint-scope', versions: ['3.7.2'], note: 'compromised release stealing npm tokens (2018)' },
];

/** Package names that are known malicious typosquats (any version). */
export const MALICIOUS_PACKAGES: { ecosystem: Ecosystem; names: string[]; note: string }[] = [
  {
    ecosystem: 'npm',
    note: 'known malicious typosquat removed from npm',
    names: [
      'flatmap-stream', 'crossenv', 'cross-env.js', 'd3.js', 'fabric-js', 'ffmepg', 'gruntcli', 'http-proxy.js', 'jquery.js', 'mongose', 'mssql.js', 'mssql-node',
      'mysqljs', 'node-fabric', 'node-opencv', 'node-opensl', 'node-openssl', 'node-sqlite', 'node-tkinter', 'nodecaffe', 'nodefabric', 'nodeffmpeg',
      'nodemailer-js', 'nodemailer.js', 'nodemssql', 'noderequest', 'nodesass', 'nodesqlite', 'opencv.js', 'openssl.js', 'proxy.js', 'shadowsock', 'smb',
      'sqlite.js', 'sqliter', 'sqlserver', 'tkinter', 'babelcli', 'discord.dll', 'electorn', 'loadyaml', 'lodashs',
    ],
  },
  {
    ecosystem: 'pypi',
    note: 'known malicious typosquat removed from PyPI',
    names: ['colourama', 'python3-dateutil', 'jeilyfish', 'acqusition', 'apidev-coop', 'bzip', 'crypt', 'django-server', 'pwd', 'setup-tools', 'telnet', 'urlib3', 'urllib', 'noblesse', 'noblesse2', 'pytagora', 'pytagora2'],
  },
];

/** Packages that are deprecated / unmaintained or commonly confused (no CVE needed). */
export const DEPRECATED: { ecosystem: Ecosystem; name: string; note: string }[] = [
  { ecosystem: 'npm', name: 'crypto', note: 'the npm "crypto" package is an empty placeholder; use the built-in node:crypto module' },
  { ecosystem: 'npm', name: 'bcrypt-nodejs', note: 'unmaintained; use bcrypt or bcryptjs' },
  { ecosystem: 'npm', name: 'jade', note: 'renamed to pug years ago and has known template-injection issues' },
  { ecosystem: 'npm', name: 'csurf', note: 'deprecated and unmaintained; use a maintained CSRF library or SameSite cookies' },
  { ecosystem: 'npm', name: 'node-uuid', note: 'deprecated; use uuid or crypto.randomUUID()' },
  { ecosystem: 'pypi', name: 'jwt', note: 'the PyPI package "jwt" is not PyJWT; AI agents often confuse them. Use pyjwt' },
  { ecosystem: 'pypi', name: 'pycryptodome-test', note: 'not the real pycryptodome' },
];

/** Popular package names used to detect likely typosquats / hallucinated look-alikes. */
export const POPULAR: Record<'npm' | 'pypi', string[]> = {
  npm: [
    'react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'vue', 'typescript', 'webpack', '@babel/core', 'eslint', 'prettier', 'jest', 'mocha',
    'chalk', 'commander', 'debug', 'dotenv', 'uuid', 'moment', 'dayjs', 'date-fns', 'body-parser', 'cors', 'helmet', 'morgan', 'mongoose', 'mongodb',
    'mysql', 'mysql2', 'redis', 'ioredis', 'sequelize', 'prisma', '@prisma/client', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'passport', 'socket.io', 'nodemailer',
    'multer', 'sharp', 'cheerio', 'puppeteer', 'playwright', 'zod', 'classnames', 'clsx', 'tailwindcss', 'postcss', 'autoprefixer', 'vite', 'rollup', 'esbuild',
    'nodemon', 'ts-node', 'tslib', 'rxjs', 'underscore', 'async', 'bluebird', 'fs-extra', 'rimraf', 'mkdirp', 'minimist', 'yargs', 'inquirer', 'cross-env',
    'concurrently', 'express-session', 'cookie-parser', 'express-rate-limit', 'stripe', 'openai', 'firebase', 'firebase-admin', '@supabase/supabase-js',
    'graphql', 'react-router', 'react-router-dom', 'redux', '@reduxjs/toolkit', 'zustand', 'styled-components', 'framer-motion', 'three', 'chart.js',
    'jquery', 'bootstrap', 'marked', 'dompurify', 'sanitize-html', 'validator', 'crypto-js', 'node-fetch', 'superagent', 'form-data', 'semver', 'colors',
    'winston', 'pino', 'aws-sdk', 'electron', 'react-native', 'expo', 'svelte', 'nuxt', 'jsdom', 'handlebars', 'mustache', 'nanoid', 'shortid', 'bullmq',
    'kafkajs', 'amqplib', 'sqlite3', 'better-sqlite3', 'knex', 'typeorm', 'drizzle-orm', 'fastify', 'immer', 'formik', 'react-hook-form', 'next-auth',
    'resend', 'twilio', '@sendgrid/mail', 'cloudinary', 'googleapis', 'langchain', '@anthropic-ai/sdk', 'groq-sdk', 'mongoose-unique-validator', 'ramda',
  ],
  pypi: [
    'requests', 'flask', 'django', 'fastapi', 'uvicorn', 'gunicorn', 'numpy', 'pandas', 'scipy', 'matplotlib', 'seaborn', 'scikit-learn', 'tensorflow', 'torch',
    'keras', 'pillow', 'sqlalchemy', 'psycopg2', 'psycopg2-binary', 'pymysql', 'pymongo', 'redis', 'celery', 'boto3', 'botocore', 'pyyaml', 'jinja2',
    'werkzeug', 'click', 'pydantic', 'httpx', 'aiohttp', 'urllib3', 'certifi', 'charset-normalizer', 'python-dateutil', 'pytz', 'setuptools',
    'beautifulsoup4', 'lxml', 'selenium', 'scrapy', 'pytest', 'black', 'flake8', 'mypy', 'cryptography', 'pyjwt', 'bcrypt', 'passlib', 'python-dotenv',
    'openai', 'anthropic', 'langchain', 'transformers', 'tiktoken', 'streamlit', 'gradio', 'plotly', 'tqdm', 'colorama', 'jsonschema', 'marshmallow',
    'alembic', 'stripe', 'twilio', 'sendgrid', 'firebase-admin', 'supabase', 'djangorestframework', 'django-cors-headers', 'flask-cors',
    'flask-sqlalchemy', 'flask-login', 'slowapi', 'starlette', 'python-multipart', 'python-jose', 'docker', 'paramiko', 'pyopenssl', 'simplejson',
    'ujson', 'orjson', 'nltk', 'spacy', 'opencv-python', 'websockets', 'sentry-sdk', 'attrs', 'tomli', 'markdown', 'bleach', 'pyotp', 'openpyxl',
    'xlsxwriter', 'reportlab', 'pypdf', 'faker', 'oauthlib', 'whitenoise', 'dj-database-url', 'jellyfish', 'pycryptodome',
  ],
};

/** Real packages that sit one edit away from a popular name. */
export const KNOWN_LEGIT_NEAR = new Set([
  'color', 'chai', 'preact', 'react-is', 'expresso', 'boto', 'jinja', 'attr', 'toml', 'tomlkit', 'mysqlclient', 'redux-thunk', 'pino-http', 'ws', 'got',
  'joi', 'yup', 'pg', 'koa', 'hono', 'ky', 'ora', 'execa', 'globby', 'nodemailer', 'request-promise', 'socket.io-client', 'vitest', 'pytest-cov', 'pydantic-settings',
  'httpcore', 'click-plugins', 'debug-js', 'mongodb-memory-server', 'puppeteer-core', 'stripe-node', 'dotenv-cli', 'uuidv4', 'sharp-cli', 'zod-to-json-schema',
]);

/** Import name differs from the distribution name for these Python packages. */
export const PY_IMPORT_NAME: Record<string, string> = {
  pyyaml: 'yaml', pillow: 'PIL', pyjwt: 'jwt', 'python-jose': 'jose', beautifulsoup4: 'bs4', 'scikit-learn': 'sklearn', 'opencv-python': 'cv2',
  'python-dotenv': 'dotenv', 'python-multipart': 'multipart', pycryptodome: 'Crypto', pycrypto: 'Crypto', 'psycopg2-binary': 'psycopg2',
  djangorestframework: 'rest_framework', 'django-cors-headers': 'corsheaders', 'flask-cors': 'flask_cors', 'flask-login': 'flask_login', pyopenssl: 'OpenSSL',
};

/** Node.js built-in modules (never declared in package.json). */
export const NODE_BUILTINS = new Set([
  'assert', 'async_hooks', 'buffer', 'child_process', 'cluster', 'console', 'constants', 'crypto', 'dgram', 'diagnostics_channel', 'dns', 'domain', 'events',
  'fs', 'http', 'http2', 'https', 'inspector', 'module', 'net', 'os', 'path', 'perf_hooks', 'process', 'punycode', 'querystring', 'readline', 'repl', 'stream',
  'string_decoder', 'sys', 'timers', 'tls', 'trace_events', 'tty', 'url', 'util', 'v8', 'vm', 'wasi', 'worker_threads', 'zlib', 'test',
]);
