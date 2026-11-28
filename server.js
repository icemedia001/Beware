'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { createDatabase } = require('./lib/db');
const { createRateLimiter } = require('./lib/fileSecurity');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.pdf': 'application/pdf',
  '.txt': 'text/plain; charset=utf-8',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.m4a': 'audio/mp4'
};

const CSP_HEADER =
  "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function buildSecurityHeaders(req) {
  const headers = {
    'Content-Security-Policy': CSP_HEADER,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin'
  };
  if (req.headers['x-forwarded-proto'] === 'https' || process.env.ENABLE_HSTS === 'true') {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  return headers;
}

function sendJson(req, res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    ...buildSecurityHeaders(req),
    ...extraHeaders,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 25 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large (max 25 MB per submission).');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        const err = new Error('Invalid JSON request body.');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function timingSafeEquals(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a || '')).digest();
  const hashB = crypto.createHash('sha256').update(String(b || '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function createApp(options = {}) {
  const isProduction = process.env.NODE_ENV === 'production';
  const store = createDatabase(options);

  const shouldSeed =
    typeof options.seed === 'boolean'
      ? options.seed
      : !isProduction || process.env.SEED_DEMO_DATA === 'true';

  if (shouldSeed) {
    store.seedIfEmpty();
  }

  const adminPassword =
    options.adminPassword !== undefined
      ? options.adminPassword
      : process.env.ADMIN_PASSWORD || (isProduction ? '' : 'beware-mod-dev');

  const rateLimiter = createRateLimiter();
  const adminSessions = new Map(); // token -> expiresAtMs
  const publicDir = path.join(__dirname, 'public');

  function verifyAdminToken(req, urlObj = null) {
    const authHeader = req.headers.authorization || '';
    let token = '';
    if (authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    } else if (urlObj && urlObj.searchParams.get('adminToken')) {
      token = urlObj.searchParams.get('adminToken');
    }
    if (!token) return false;
    const exp = adminSessions.get(token);
    if (!exp || exp < Date.now()) {
      adminSessions.delete(token);
      return false;
    }
    return true;
  }

  function enforceRateLimit(req, res, bucket, limit, windowMs) {
    if (options.disableRateLimit) return true;
    const ip = getClientIp(req);
    const result = rateLimiter.check(`${bucket}:${ip}`, limit, windowMs);
    if (!result.allowed) {
      sendJson(
        req,
        res,
        429,
        { error: `Too many requests. Please wait ${result.retryAfterSeconds}s and try again.` },
        { 'Retry-After': String(result.retryAfterSeconds) }
      );
      return false;
    }
    return true;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);

      // --- Public API Routes ---
      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(req, res, 200, {
          ok: true,
          mode: isProduction ? 'production' : 'development',
          moderationRequired: store.getModerationRequired(),
          timestamp: new Date().toISOString()
        });
      }

      if (pathname === '/api/stats' && req.method === 'GET') {
        return sendJson(req, res, 200, store.getStats());
      }

      if (pathname === '/api/profiles' && req.method === 'GET') {
        const q = url.searchParams.get('q') || '';
        const category = url.searchParams.get('category') || 'ALL';
        const gender = url.searchParams.get('gender') || 'ALL';
        const dangerous = url.searchParams.get('dangerous') === 'true';
        const sort = url.searchParams.get('sort') || 'risk';
        const profiles = store.listProfiles({ q, category, gender, dangerous, sort });
        return sendJson(req, res, 200, { profiles, stats: store.getStats() });
      }

      if (pathname === '/api/profiles/match-check' && req.method === 'POST') {
        const body = await readJsonBody(req, 64 * 1024);
        const matches = store.findMatchingProfiles({
          name: body.name || '',
          age: body.age || null
        });
        return sendJson(req, res, 200, { matches });
      }

      if (pathname.startsWith('/api/profiles/') && req.method === 'GET') {
        const id = pathname.slice('/api/profiles/'.length);
        if (!id || id.includes('/')) {
          return sendJson(req, res, 404, { error: 'Profile not found.' });
        }
        const profile = store.getProfileDetail(id);
        if (!profile) {
          return sendJson(req, res, 404, { error: 'Profile not found.' });
        }
        return sendJson(req, res, 200, { profile });
      }

      if (pathname === '/api/reports' && req.method === 'POST') {
        if (!enforceRateLimit(req, res, 'reports', 10, 15 * 60 * 1000)) return;
        const body = await readJsonBody(req);
        // Public endpoint cannot force approval status
        const { forceStatus: _ignored, ...safeBody } = body || {};
        const result = store.createReport(safeBody);
        return sendJson(req, res, 201, {
          ...result,
          stats: store.getStats()
        });
      }

      if (pathname === '/api/search/image' && req.method === 'POST') {
        if (!enforceRateLimit(req, res, 'img_search', 60, 60 * 1000)) return;
        const body = await readJsonBody(req, 256 * 1024);
        const results = store.searchByImage(
          { dhash: body.dhash, colorVec: body.colorVec },
          {
            q: body.q || '',
            category: body.category || 'ALL',
            gender: body.gender || 'ALL',
            dangerous: body.dangerous === true,
            minScore: typeof body.minScore === 'number' ? body.minScore : 52
          }
        );
        return sendJson(req, res, 200, { profiles: results });
      }

      if (pathname === '/api/disputes' && req.method === 'POST') {
        if (!enforceRateLimit(req, res, 'disputes', 10, 15 * 60 * 1000)) return;
        const body = await readJsonBody(req, 64 * 1024);
        const dispute = store.submitDispute({
          profileId: body.profileId,
          reason: body.reason,
          details: body.details,
          contactHint: body.contactHint
        });
        return sendJson(req, res, 201, { dispute });
      }

      // --- Moderator / Admin API Routes ---
      if (pathname === '/api/admin/login' && req.method === 'POST') {
        if (!enforceRateLimit(req, res, 'admin_login', 10, 15 * 60 * 1000)) return;
        if (!adminPassword) {
          return sendJson(req, res, 503, {
            error: 'Moderator access is disabled: ADMIN_PASSWORD environment variable is not set.'
          });
        }
        const body = await readJsonBody(req, 16 * 1024);
        if (!timingSafeEquals(body.password || '', adminPassword)) {
          return sendJson(req, res, 401, { error: 'Invalid moderator passcode.' });
        }
        const token = crypto.randomBytes(32).toString('hex');
        adminSessions.set(token, Date.now() + 8 * 60 * 60 * 1000);
        return sendJson(req, res, 200, { token });
      }

      if (pathname.startsWith('/api/admin/')) {
        if (!verifyAdminToken(req, url)) {
          return sendJson(req, res, 401, { error: 'Moderator authentication required.' });
        }

        if (pathname === '/api/admin/dashboard' && req.method === 'GET') {
          return sendJson(req, res, 200, {
            pendingReports: store.listPendingReports(),
            disputes: store.listDisputes(),
            profiles: store.listAdminProfiles(),
            auditLogs: store.listAuditLogs(50),
            moderationRequired: store.getModerationRequired(),
            stats: store.getStats()
          });
        }

        const modReportMatch = /^\/api\/admin\/reports\/([^/]+)\/moderate$/.exec(pathname);
        if (modReportMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const profile = store.moderateReport(
            modReportMatch[1],
            body.decision,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            profile,
            pendingReports: store.listPendingReports(),
            stats: store.getStats()
          });
        }

        const disputeResolveMatch = /^\/api\/admin\/disputes\/([^/]+)\/resolve$/.exec(pathname);
        if (disputeResolveMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const disputes = store.resolveDispute(
            disputeResolveMatch[1],
            body.decision,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            disputes,
            stats: store.getStats()
          });
        }

        const profileStatusMatch = /^\/api\/admin\/profiles\/([^/]+)\/status$/.exec(pathname);
        if (profileStatusMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const profile = store.setProfileModerationStatus(
            profileStatusMatch[1],
            body.status,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            profile,
            stats: store.getStats()
          });
        }

        if (pathname === '/api/admin/settings/moderation' && req.method === 'POST') {
          const body = await readJsonBody(req, 16 * 1024);
          const enabled = store.setModerationSetting(Boolean(body.enabled), 'moderator');
          return sendJson(req, res, 200, {
            moderationRequired: enabled,
            stats: store.getStats()
          });
        }

        return sendJson(req, res, 404, { error: 'Admin endpoint not found.' });
      }

      // --- Protected Upload Serving ---
      if (pathname.startsWith('/api/uploads/') && req.method === 'GET') {
        const filename = path.basename(pathname.slice('/api/uploads/'.length));
        const filePath = path.join(store.uploadsDir, filename);
        if (!filePath.startsWith(store.uploadsDir) || !fs.existsSync(filePath)) {
          res.writeHead(404, buildSecurityHeaders(req));
          return res.end('File not found');
        }

        const access = store.isUploadPubliclyAccessible(filename);
        const isMod = verifyAdminToken(req, url);
        if (!access.accessible && !isMod) {
          res.writeHead(403, buildSecurityHeaders(req));
          return res.end('Forbidden');
        }

        const ext = path.extname(filename).toLowerCase();
        const mime = MIME_TYPES[ext] || 'application/octet-stream';
        const isSafeInlineImage = ['.png', '.jpg', '.jpeg', '.webp', '.gif'].includes(ext);
        const headers = {
          ...buildSecurityHeaders(req),
          'Content-Type': mime,
          'Cache-Control': access.accessible ? 'public, max-age=86400' : 'no-store'
        };
        if (!isSafeInlineImage) {
          headers['Content-Disposition'] = `attachment; filename="${filename}"`;
        }

        res.writeHead(200, headers);
        return fs.createReadStream(filePath).pipe(res);
      }

      // --- Static Frontend Serving ---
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
      const status = err.statusCode || 500;
      return sendJson(req, res, status, { error: err.message || 'Internal server error' });
    }
  });

  return { server, store };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';
  const { server, store } = createApp();

  server.listen(port, host, () => {
    console.log(`Beware server listening at http://${host}:${port}`);
    if (process.env.NODE_ENV !== 'production' && !process.env.ADMIN_PASSWORD) {
      console.log('Dev moderator passcode: beware-mod-dev (set ADMIN_PASSWORD in production)');
    }
  });

  function shutdown() {
    server.close(() => {
      store.db.close();
      process.exit(0);
    });
  }
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp };
