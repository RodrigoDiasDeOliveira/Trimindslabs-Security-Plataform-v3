import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import crypto from 'crypto';
import {defineConfig} from 'vite';

const PREVIEW_TENANT_ID = '550e8400-e29b-41d4-a716-446655440000';
const PREVIEW_ADMIN_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
const PREVIEW_USERNAME = 'admin';
const PREVIEW_PASSWORD = 'agentic';

const previewRegistrations = new Map<string, { tenantId: string; username: string; password: string }>();

function previewAuthAdapter() {
  return {
    name: 'triminds-preview-auth-adapter',
    configureServer(server: any) {
      server.middlewares.use('/auth/login', (req: any, res: any, next: any) => {
        if (req.method !== 'POST') return next();

        let body = '';
        req.on('data', (chunk: Buffer) => { body += chunk.toString(); });
        req.on('end', () => {
          try {
            const input = JSON.parse(body || '{}');
            const tenantId = String(input.tenantId || '').trim();
            const username = String(input.username || '').trim();
            const password = String(input.password || '');

            const registered = previewRegistrations.get(username);
            const validPreviewRegistration = registered
              && registered.password === password
              && (!tenantId || registered.tenantId === tenantId);

            if (
              !(
                (!tenantId || tenantId === PREVIEW_TENANT_ID) &&
                username === PREVIEW_USERNAME &&
                password === PREVIEW_PASSWORD
              ) && !validPreviewRegistration
            ) {
              res.statusCode = 401;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({
                error: 'INVALID_CREDENTIALS',
                message: 'Credenciais de Preview inválidas.'
              }));
              return;
            }

            const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
            const payload = Buffer.from(JSON.stringify({
              sub: validPreviewRegistration ? crypto.randomUUID() : PREVIEW_ADMIN_ID,
              tenant_id: validPreviewRegistration ? registered?.tenantId : PREVIEW_TENANT_ID,
              username,
              roles: ['ROLE_TENANT_ADMIN'],
              preview: true
            })).toString('base64url');

            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({
              token: `${header}.${payload}.preview`,
              accessToken: `${header}.${payload}.preview`,
              tenantId: validPreviewRegistration ? registered.tenantId : PREVIEW_TENANT_ID,
              preview: true
            }));
          } catch {
            res.statusCode = 400;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'INVALID_REQUEST' }));
          }
        });
      });

      server.middlewares.use('/api/v1/identity/registration', (req: any, res: any, next: any) => {
        if (req.method !== 'POST') return next();

        let body = '';
        req.on('data', (chunk: Buffer) => { body += chunk.toString(); });
        req.on('end', () => {
          try {
            const input = JSON.parse(body || '{}');
            const tenantName = String(input.tenantName || '').trim();
            const fullName = String(input.fullName || '').trim();
            const username = String(input.username || '').trim();
            const email = String(input.email || '').trim().toLowerCase();
            const password = String(input.password || '');

            if (!tenantName || !fullName || !username || !email || password.length < 12) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'INVALID_REGISTRATION' }));
              return;
            }

            const tenantId = crypto.randomUUID();
            previewRegistrations.set(username, { tenantId, username, password });

            res.statusCode = 201;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({
              tenantId,
              username,
              status: 'ACTIVE',
              preview: true
            }));
          } catch {
            res.statusCode = 400;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'INVALID_REQUEST' }));
          }
        });
      });
    }
  };
}

export default defineConfig(() => {
  return {
    plugins: [previewAuthAdapter(), react(), tailwindcss()],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
