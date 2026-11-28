'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { createApiRouter, buildSecurityHeaders, MIME_TYPES } = require('./lib/router');

function createApp(options = {}) {
  const router = createApiRouter(options);
  const publicDir = path.join(__dirname, 'public');

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);

      if (pathname.startsWith('/api/')) {
        return await router.handleApiRequest(req, res);
      }

      let staticRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      if (staticRel.includes('..')) {
        res.writeHead(403, buildSecurityHeaders(req));
        return res.end('Forbidden');
      }
      let staticPath = path.join(publicDir, staticRel);
      if (!fs.existsSync(staticPath) || fs.statSync(staticPath).isDirectory()) {
        staticPath = path.join(publicDir, 'index.html');
      }
      const ext = path.extname(staticPath).toLowerCase();
      res.writeHead(200, {
        ...buildSecurityHeaders(req),
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream'
      });
      return fs.createReadStream(staticPath).pipe(res);
    } catch (err) {
      res.writeHead(500, buildSecurityHeaders(req));
      return res.end(err.message || 'Internal server error');
    }
  });

  return { server, store: router.store, ensureReady: router.ensureReady };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';
  const { server, store, ensureReady } = createApp();

  ensureReady()
    .then(() => {
      server.listen(port, host, () => {
        console.log(`Beware server listening at http://${host}:${port} (driver: ${store.driver})`);
        if (process.env.NODE_ENV !== 'production' && !process.env.ADMIN_PASSWORD) {
          console.log('Dev moderator passcode: beware-mod-dev (set ADMIN_PASSWORD in production)');
        }
      });
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exit(1);
    });

  function shutdown() {
    server.close(async () => {
      await store.close();
      process.exit(0);
    });
  }
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp };
