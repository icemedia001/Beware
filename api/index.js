'use strict';

const { URL } = require('node:url');
const { createApiRouter } = require('../lib/router');

const router = createApiRouter();

module.exports = async function handler(req, res) {
  const parsed = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const routeParam = parsed.searchParams.get('__route');
  if (routeParam !== null) {
    parsed.searchParams.delete('__route');
    const qs = parsed.searchParams.toString();
    req.url = `/api/${routeParam}${qs ? `?${qs}` : ''}`;
  }
  return router.handleApiRequest(req, res);
};
