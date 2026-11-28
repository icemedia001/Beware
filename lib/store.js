'use strict';

const { createPostgresStore } = require('./postgresStore');
const { createSqliteStore } = require('./sqliteStore');

function createStore(options = {}) {
  const hasPg = Boolean(
    options.connectionString ||
      options.pool ||
      process.env.DATABASE_URL ||
      process.env.POSTGRES_URL
  );
  if (hasPg) {
    return createPostgresStore(options);
  }
  return createSqliteStore(options);
}

module.exports = {
  createStore
};
