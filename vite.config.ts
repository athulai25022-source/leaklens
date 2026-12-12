import { defineConfig, type Plugin } from 'vitest/config';
import react from '@vitejs/plugin-react';

/**
 * Production-only Content Security Policy: the app makes no network requests,
 * so connect-src 'none' guarantees uploaded code cannot be sent anywhere.
 * (Not applied in dev, where Vite needs inline scripts and a websocket.)
 */
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";

const cspPlugin = (): Plugin => ({
  name: 'leaklens-csp',
  apply: 'build',
  transformIndexHtml: (html) =>
    html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
});

export default defineConfig({
  plugins: [react(), cspPlugin()],
  test: { include: ['tests/**/*.test.ts'], environment: 'node' },
});
