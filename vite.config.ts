import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const PROD_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'self';";

/**
 * Inject strict CSP meta tag ONLY in production builds (`dist/index.html`) so that
 * `vite dev` HMR inline `<style>` injection works cleanly in browsers during development,
 * while production bundles and Tauri (`tauri.conf.json`) enforce strict zero-inline CSP.
 */
function injectProductionCsp(): Plugin {
  return {
    name: 'netguard-prod-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace(
        '<title>',
        `<meta http-equiv="Content-Security-Policy" content="${PROD_CSP}" />\n    <title>`,
      );
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), injectProductionCsp()],
  clearScreen: false,
  server: {
    host: '127.0.0.1',
    port: 1420,
    strictPort: true,
  },
  build: {
    chunkSizeWarningLimit: 600,
  },
});
