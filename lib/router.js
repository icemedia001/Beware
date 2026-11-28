'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { createStore } = require('./store');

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

function readJsonBody(req, maxBytes = 4.2 * 1024 * 1024) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return Promise.resolve(req.body);
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large (max 4.2 MB per submission). Please attach smaller files.');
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

function createApiRouter(options = {}) {
  const isProduction = process.env.NODE_ENV === 'production';
  const store = options.store || createStore(options);

  const shouldSeed =
    typeof options.seed === 'boolean'
      ? options.seed
      : !isProduction || process.env.SEED_DEMO_DATA === 'true';

  let bootPromise = null;
  async function ensureReady() {
    if (!bootPromise) {
      bootPromise = (async () => {
        await store.init();
        if (shouldSeed) {
          await store.seedIfEmpty();
        }
      })().catch((err) => {
        bootPromise = null;
        throw err;
      });
    }
    return bootPromise;
  }

  const adminPassword =
    options.adminPassword !== undefined
      ? options.adminPassword
      : process.env.ADMIN_PASSWORD || (isProduction ? '' : 'beware-mod-dev');

  async function verifyAdminToken(req, urlObj = null) {
    const authHeader = req.headers.authorization || '';
    let token = '';
    if (authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    } else if (urlObj && urlObj.searchParams.get('adminToken')) {
      token = urlObj.searchParams.get('adminToken');
    }
    if (!token) return false;
    return store.verifyAdminSession(token);
  }

  async function enforceRateLimit(req, res, bucket, limit, windowMs) {
    if (options.disableRateLimit) return true;
    const ip = getClientIp(req);
    const result = await store.checkRateLimit(`${bucket}:${ip}`, limit, windowMs);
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

  async function handleApiRequest(req, res) {
    try {
      await ensureReady();
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = decodeURIComponent(url.pathname);

      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(req, res, 200, {
          ok: true,
          driver: store.driver,
          mode: isProduction ? 'production' : 'development',
          moderationRequired: await store.getModerationRequired(),
          timestamp: new Date().toISOString()
        });
      }

      if (pathname === '/api/stats' && req.method === 'GET') {
        return sendJson(req, res, 200, await store.getStats());
      }

      if (pathname === '/api/profiles' && req.method === 'GET') {
        const q = url.searchParams.get('q') || '';
        const category = url.searchParams.get('category') || 'ALL';
        const gender = url.searchParams.get('gender') || 'ALL';
        const dangerous = url.searchParams.get('dangerous') === 'true';
        const sort = url.searchParams.get('sort') || 'risk';
        const limit = Number(url.searchParams.get('limit') || 200);
        const offset = Number(url.searchParams.get('offset') || 0);
        const profiles = await store.listProfiles({ q, category, gender, dangerous, sort, limit, offset });
        return sendJson(req, res, 200, { profiles, stats: await store.getStats() });
      }

      if (pathname === '/api/profiles/match-check' && req.method === 'POST') {
        const body = await readJsonBody(req, 64 * 1024);
        const matches = await store.findMatchingProfiles({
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
        const profile = await store.getProfileDetail(id);
        if (!profile) {
          return sendJson(req, res, 404, { error: 'Profile not found.' });
        }
        return sendJson(req, res, 200, { profile });
      }

      if (pathname === '/api/reports' && req.method === 'POST') {
        if (!(await enforceRateLimit(req, res, 'reports', 10, 15 * 60 * 1000))) return;
        const body = await readJsonBody(req);
        const { forceStatus: _ignored, ...safeBody } = body || {};
        const result = await store.createReport(safeBody);
        return sendJson(req, res, 201, {
          ...result,
          stats: await store.getStats()
        });
      }

      if (pathname === '/api/search/image' && req.method === 'POST') {
        if (!(await enforceRateLimit(req, res, 'img_search', 60, 60 * 1000))) return;
        const body = await readJsonBody(req, 256 * 1024);
        const results = await store.searchByImage(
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
        if (!(await enforceRateLimit(req, res, 'disputes', 10, 15 * 60 * 1000))) return;
        const body = await readJsonBody(req, 64 * 1024);
        const dispute = await store.submitDispute({
          profileId: body.profileId,
          reason: body.reason,
          details: body.details,
          contactHint: body.contactHint
        });
        return sendJson(req, res, 201, { dispute });
      }

      if (pathname === '/api/admin/login' && req.method === 'POST') {
        if (!(await enforceRateLimit(req, res, 'admin_login', 10, 15 * 60 * 1000))) return;
        if (!adminPassword) {
          return sendJson(req, res, 503, {
            error: 'Moderator access is disabled: ADMIN_PASSWORD environment variable is not set.'
          });
        }
        const body = await readJsonBody(req, 16 * 1024);
        if (!timingSafeEquals(body.password || '', adminPassword)) {
          return sendJson(req, res, 401, { error: 'Invalid moderator passcode.' });
        }
        const token = await store.createAdminSession();
        return sendJson(req, res, 200, { token });
      }

      if (pathname.startsWith('/api/admin/')) {
        if (!(await verifyAdminToken(req, url))) {
          return sendJson(req, res, 401, { error: 'Moderator authentication required.' });
        }

        if (pathname === '/api/admin/dashboard' && req.method === 'GET') {
          return sendJson(req, res, 200, {
            pendingReports: await store.listPendingReports(),
            disputes: await store.listDisputes(),
            profiles: await store.listAdminProfiles(),
            auditLogs: await store.listAuditLogs(50),
            moderationRequired: await store.getModerationRequired(),
            stats: await store.getStats()
          });
        }

        const modReportMatch = /^\/api\/admin\/reports\/([^/]+)\/moderate$/.exec(pathname);
        if (modReportMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const profile = await store.moderateReport(
            modReportMatch[1],
            body.decision,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            profile,
            pendingReports: await store.listPendingReports(),
            stats: await store.getStats()
          });
        }

        const disputeResolveMatch = /^\/api\/admin\/disputes\/([^/]+)\/resolve$/.exec(pathname);
        if (disputeResolveMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const disputes = await store.resolveDispute(
            disputeResolveMatch[1],
            body.decision,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            disputes,
            stats: await store.getStats()
          });
        }

        const profileStatusMatch = /^\/api\/admin\/profiles\/([^/]+)\/status$/.exec(pathname);
        if (profileStatusMatch && req.method === 'POST') {
          const body = await readJsonBody(req, 32 * 1024);
          const profile = await store.setProfileModerationStatus(
            profileStatusMatch[1],
            body.status,
            'moderator',
            body.notes || ''
          );
          return sendJson(req, res, 200, {
            profile,
            stats: await store.getStats()
          });
        }

        if (pathname === '/api/admin/settings/moderation' && req.method === 'POST') {
          const body = await readJsonBody(req, 16 * 1024);
          const enabled = await store.setModerationSetting(Boolean(body.enabled), 'moderator');
          return sendJson(req, res, 200, {
            moderationRequired: enabled,
            stats: await store.getStats()
          });
        }

        return sendJson(req, res, 404, { error: 'Admin endpoint not found.' });
      }

      if (pathname.startsWith('/api/uploads/') && req.method === 'GET') {
        const filename = path.basename(pathname.slice('/api/uploads/'.length));
        const record = await store.getUploadRecord(filename);
        if (!record) {
          res.writeHead(404, buildSecurityHeaders(req));
          return res.end('File not found');
        }

        const isMod = await verifyAdminToken(req, url);
        if (!record.accessible && !isMod) {
          res.writeHead(403, buildSecurityHeaders(req));
          return res.end('Forbidden');
        }

        const ext = path.extname(filename).toLowerCase();
        const mime = record.mimeType || MIME_TYPES[ext] || 'application/octet-stream';
        const isSafeInlineImage = ['.png', '.jpg', '.jpeg', '.webp', '.gif'].includes(ext);
        const headers = {
          ...buildSecurityHeaders(req),
          'Content-Type': mime,
          'Content-Length': record.buffer.length,
          'Cache-Control': record.accessible ? 'public, max-age=86400' : 'no-store'
        };
        if (!isSafeInlineImage) {
          headers['Content-Disposition'] = `attachment; filename="${filename}"`;
        }

        res.writeHead(200, headers);
        return res.end(record.buffer);
      }

      return sendJson(req, res, 404, { error: 'API route not found.' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(req, res, status, { error: err.message || 'Internal server error' });
    }
  }

  return {
    store,
    ensureReady,
    handleApiRequest,
    buildSecurityHeaders
  };
}

module.exports = {
  createApiRouter,
  buildSecurityHeaders,
  MIME_TYPES
};
