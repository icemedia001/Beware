'use strict';

function createStore(options = {}) {
  const hasPg = Boolean(
    options.connectionString ||
      options.pool ||
      process.env.DATABASE_URL ||
      process.env.POSTGRES_URL
  );

  if (hasPg) {
    const { createPostgresStore } = require('./postgresStore');
    return createPostgresStore(options);
  }

  if (process.env.VERCEL && !options.dbPath) {
    const configErr = () => {
      const err = new Error(
        'Database not configured: add DATABASE_URL (Neon PostgreSQL connection string) in Vercel Environment Variables and redeploy.'
      );
      err.statusCode = 503;
      return err;
    };
    return {
      driver: 'unconfigured',
      init: async () => {
        throw configErr();
      },
      close: async () => {},
      seedIfEmpty: async () => {},
      getModerationRequired: async () => true,
      verifyAdminSession: async () => false,
      checkRateLimit: async () => ({ allowed: true, remaining: 10, retryAfterSeconds: 1 })
    };
  }

  // Lazy-load SQLite only when Postgres is not configured (local dev/tests)
  const { createSqliteStore } = require('./sqliteStore');
  return createSqliteStore(options);
}

module.exports = {
  createStore
};
