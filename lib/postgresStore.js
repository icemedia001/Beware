'use strict';

const crypto = require('node:crypto');
const { Pool } = require('pg');
const { computeVisualMatchScore, generatePortraitPNG } = require('./imageHash');
const { sanitizeUploadedFile } = require('./fileSecurity');
const {
  VALID_CATEGORIES,
  normalizeName,
  safeJsonParse,
  validateReportPayload,
  buildProfileSummary
} = require('./validation');

function createPostgresStore(options = {}) {
  const connectionString =
    options.connectionString || process.env.DATABASE_URL || process.env.POSTGRES_URL;
  const isLocalPg =
    connectionString &&
    (connectionString.includes('localhost') || connectionString.includes('127.0.0.1'));

  const pool =
    options.pool ||
    new Pool({
      connectionString,
      max: Number(process.env.PG_POOL_MAX || 5),
      idleTimeoutMillis: 15000,
      connectionTimeoutMillis: 10000,
      ssl: isLocalPg ? false : { rejectUnauthorized: false }
    });

  let initPromise = null;

  async function init() {
    if (initPromise) return initPromise;
    initPromise = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS profiles (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          normalized_name TEXT NOT NULL,
          aliases TEXT NOT NULL DEFAULT '',
          age INTEGER NOT NULL,
          gender TEXT NOT NULL DEFAULT '',
          location_hint TEXT NOT NULL DEFAULT '',
          physical_description TEXT NOT NULL DEFAULT '',
          moderation_status TEXT NOT NULL DEFAULT 'approved',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_profiles_norm_name ON profiles(normalized_name);
        CREATE INDEX IF NOT EXISTS idx_profiles_mod_status ON profiles(moderation_status);

        CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY,
          profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
          reporter_code TEXT NOT NULL,
          reporter_alias TEXT NOT NULL DEFAULT 'Anonymous Survivor',
          reported_age INTEGER NOT NULL,
          categories_json TEXT NOT NULL,
          statement TEXT NOT NULL,
          incident_date TEXT NOT NULL DEFAULT '',
          location_hint TEXT NOT NULL DEFAULT '',
          proof_note TEXT NOT NULL DEFAULT '',
          moderation_status TEXT NOT NULL DEFAULT 'approved',
          moderation_notes TEXT NOT NULL DEFAULT '',
          moderated_at TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_reports_profile ON reports(profile_id);
        CREATE INDEX IF NOT EXISTS idx_reports_mod_status ON reports(moderation_status);

        CREATE TABLE IF NOT EXISTS profile_photos (
          id TEXT PRIMARY KEY,
          profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
          report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
          filename TEXT NOT NULL,
          mime_type TEXT NOT NULL,
          dhash TEXT NOT NULL DEFAULT '',
          color_vec_json TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_photos_profile ON profile_photos(profile_id);

        CREATE TABLE IF NOT EXISTS report_proofs (
          id TEXT PRIMARY KEY,
          report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
          profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
          filename TEXT NOT NULL,
          original_name TEXT NOT NULL,
          mime_type TEXT NOT NULL,
          file_size INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_proofs_report ON report_proofs(report_id);

        CREATE TABLE IF NOT EXISTS stored_files (
          filename TEXT PRIMARY KEY,
          mime_type TEXT NOT NULL,
          data BYTEA NOT NULL,
          byte_size INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS disputes (
          id TEXT PRIMARY KEY,
          profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
          reason TEXT NOT NULL,
          details TEXT NOT NULL,
          contact_hint TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'open',
          resolution_notes TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          resolved_at TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
          id TEXT PRIMARY KEY,
          action TEXT NOT NULL,
          target_type TEXT NOT NULL,
          target_id TEXT NOT NULL,
          moderator TEXT NOT NULL,
          notes TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS admin_sessions (
          token_hash TEXT PRIMARY KEY,
          expires_at BIGINT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
          bucket_key TEXT PRIMARY KEY,
          count INTEGER NOT NULL,
          reset_at BIGINT NOT NULL
        );
      `);

      const defaultModeration =
        typeof options.requireModeration === 'boolean'
          ? options.requireModeration
          : process.env.REQUIRE_MODERATION !== 'false';

      await pool.query(
        `INSERT INTO settings (key, value)
         VALUES ('require_moderation', $1)
         ON CONFLICT (key) DO NOTHING`,
        [defaultModeration ? 'true' : 'false']
      );

      if (typeof options.requireModeration === 'boolean') {
        await pool.query(
          `UPDATE settings SET value = $1 WHERE key = 'require_moderation'`,
          [options.requireModeration ? 'true' : 'false']
        );
      }
    })();
    return initPromise;
  }

  async function getModerationRequired() {
    await init();
    const { rows } = await pool.query(
      "SELECT value FROM settings WHERE key = 'require_moderation'"
    );
    return rows[0] ? rows[0].value === 'true' : true;
  }

  async function logAudit(clientOrPool, action, targetType, targetId, moderator = 'moderator', notes = '') {
    await clientOrPool.query(
      `INSERT INTO audit_logs (id, action, target_type, target_id, moderator, notes, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        crypto.randomUUID(),
        action,
        targetType,
        targetId,
        String(moderator || 'moderator').slice(0, 80),
        String(notes || '').slice(0, 500),
        new Date().toISOString()
      ]
    );
  }

  async function hydrateProfilesBatch(profileRows, includeUnapproved = false) {
    if (profileRows.length === 0) return [];
    const ids = profileRows.map((p) => p.id);

    const statusJoin = includeUnapproved ? '' : "AND r.moderation_status = 'approved'";
    const reportsRes = await pool.query(
      `SELECT r.* FROM reports r
       WHERE r.profile_id = ANY($1) ${statusJoin}
       ORDER BY r.created_at DESC`,
      [ids]
    );

    const photosRes = includeUnapproved
      ? await pool.query(
          `SELECT id, profile_id, report_id, filename, mime_type, dhash, color_vec_json, created_at
           FROM profile_photos WHERE profile_id = ANY($1) ORDER BY created_at ASC`,
          [ids]
        )
      : await pool.query(
          `SELECT p.id, p.profile_id, p.report_id, p.filename, p.mime_type, p.dhash, p.color_vec_json, p.created_at
           FROM profile_photos p
           JOIN reports r ON r.id = p.report_id
           WHERE p.profile_id = ANY($1) AND r.moderation_status = 'approved'
           ORDER BY p.created_at ASC`,
          [ids]
        );

    const proofsRes = includeUnapproved
      ? await pool.query(
          `SELECT id, profile_id, report_id, filename, original_name, mime_type, file_size, created_at
           FROM report_proofs WHERE profile_id = ANY($1) ORDER BY created_at DESC`,
          [ids]
        )
      : await pool.query(
          `SELECT pr.id, pr.profile_id, pr.report_id, pr.filename, pr.original_name, pr.mime_type, pr.file_size, pr.created_at
           FROM report_proofs pr
           JOIN reports r ON r.id = pr.report_id
           WHERE pr.profile_id = ANY($1) AND r.moderation_status = 'approved'
           ORDER BY pr.created_at DESC`,
          [ids]
        );

    const reportsMap = new Map();
    const photosMap = new Map();
    const proofsMap = new Map();

    for (const r of reportsRes.rows) {
      if (!reportsMap.has(r.profile_id)) reportsMap.set(r.profile_id, []);
      reportsMap.get(r.profile_id).push(r);
    }
    for (const ph of photosRes.rows) {
      if (!photosMap.has(ph.profile_id)) photosMap.set(ph.profile_id, []);
      photosMap.get(ph.profile_id).push(ph);
    }
    for (const pr of proofsRes.rows) {
      if (!proofsMap.has(pr.profile_id)) proofsMap.set(pr.profile_id, []);
      proofsMap.get(pr.profile_id).push(pr);
    }

    return profileRows.map((row) =>
      buildProfileSummary(
        row,
        reportsMap.get(row.id) || [],
        photosMap.get(row.id) || [],
        proofsMap.get(row.id) || []
      )
    );
  }

  async function listProfiles(filters = {}) {
    await init();
    const {
      q = '',
      category = '',
      gender = '',
      dangerous = false,
      sort = 'risk',
      limit = 200,
      offset = 0
    } = filters;

    const conditions = ["moderation_status = 'approved'"];
    const params = [];

    if (q && q.trim()) {
      params.push(`%${q.trim()}%`);
      const pIdx = params.length;
      conditions.push(
        `(name ILIKE $${pIdx} OR aliases ILIKE $${pIdx} OR location_hint ILIKE $${pIdx} OR physical_description ILIKE $${pIdx} OR gender ILIKE $${pIdx})`
      );
    }

    if (gender && gender !== 'ALL') {
      params.push(gender.trim());
      conditions.push(`LOWER(gender) = LOWER($${params.length})`);
    }

    const whereSql = conditions.join(' AND ');
    const { rows } = await pool.query(`SELECT * FROM profiles WHERE ${whereSql}`, params);

    let results = (await hydrateProfilesBatch(rows, false)).filter((p) => p.reportCount > 0);

    if (category && category !== 'ALL') {
      results = results.filter((p) => p.categories.includes(category));
    }

    if (dangerous) {
      results = results.filter((p) => p.isHighlyDangerous);
    }

    if (sort === 'recent') {
      results.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    } else if (sort === 'name') {
      results.sort((a, b) => a.name.localeCompare(b.name));
    } else {
      results.sort((a, b) => {
        if (b.isHighlyDangerous !== a.isHighlyDangerous) {
          return Number(b.isHighlyDangerous) - Number(a.isHighlyDangerous);
        }
        if (b.reportCount !== a.reportCount) {
          return b.reportCount - a.reportCount;
        }
        return b.updatedAt.localeCompare(a.updatedAt);
      });
    }

    const safeOffset = Math.max(0, Number(offset) || 0);
    const safeLimit = Math.min(200, Math.max(1, Number(limit) || 200));
    return results.slice(safeOffset, safeOffset + safeLimit);
  }

  async function getProfileDetail(id, optionsDetail = {}) {
    await init();
    const includeUnapproved = optionsDetail.includeUnapproved === true;
    const { rows } = includeUnapproved
      ? await pool.query('SELECT * FROM profiles WHERE id = $1', [id])
      : await pool.query(
          "SELECT * FROM profiles WHERE id = $1 AND moderation_status = 'approved'",
          [id]
        );
    const profileRow = rows[0];
    if (!profileRow) return null;

    const statusClause = includeUnapproved ? '' : "AND moderation_status = 'approved'";
    const reportsRes = await pool.query(
      `SELECT * FROM reports WHERE profile_id = $1 ${statusClause} ORDER BY created_at DESC`,
      [id]
    );
    const reports = reportsRes.rows;
    if (!includeUnapproved && reports.length === 0) return null;

    const photosRes = includeUnapproved
      ? await pool.query('SELECT * FROM profile_photos WHERE profile_id = $1 ORDER BY created_at ASC', [id])
      : await pool.query(
          `SELECT p.* FROM profile_photos p
           JOIN reports r ON r.id = p.report_id
           WHERE p.profile_id = $1 AND r.moderation_status = 'approved'
           ORDER BY p.created_at ASC`,
          [id]
        );
    const proofsRes = includeUnapproved
      ? await pool.query('SELECT * FROM report_proofs WHERE profile_id = $1 ORDER BY created_at DESC', [id])
      : await pool.query(
          `SELECT pr.* FROM report_proofs pr
           JOIN reports r ON r.id = pr.report_id
           WHERE pr.profile_id = $1 AND r.moderation_status = 'approved'
           ORDER BY pr.created_at DESC`,
          [id]
        );

    const summary = buildProfileSummary(profileRow, reports, photosRes.rows, proofsRes.rows);

    const proofsByReport = new Map();
    for (const p of proofsRes.rows) {
      if (!proofsByReport.has(p.report_id)) proofsByReport.set(p.report_id, []);
      proofsByReport.get(p.report_id).push({
        id: p.id,
        url: `/api/uploads/${p.filename}`,
        originalName: p.original_name,
        mimeType: p.mime_type,
        fileSize: p.file_size,
        createdAt: p.created_at
      });
    }

    const photosByReport = new Map();
    for (const ph of photosRes.rows) {
      if (!photosByReport.has(ph.report_id)) photosByReport.set(ph.report_id, []);
      photosByReport.get(ph.report_id).push({
        id: ph.id,
        url: `/api/uploads/${ph.filename}`,
        mimeType: ph.mime_type
      });
    }

    return {
      ...summary,
      reports: reports.map((r) => ({
        id: r.id,
        reporterAlias: r.reporter_alias,
        reportedAge: r.reported_age,
        categories: safeJsonParse(r.categories_json, []),
        statement: r.statement,
        incidentDate: r.incident_date,
        locationHint: r.location_hint,
        proofNote: r.proof_note,
        moderationStatus: r.moderation_status,
        createdAt: r.created_at,
        proofs: proofsByReport.get(r.id) || [],
        photos: photosByReport.get(r.id) || []
      }))
    };
  }

  async function searchByImage(signature, filters = {}) {
    if (!signature || !signature.dhash) return [];
    const { q = '', category = '', gender = 'ALL', dangerous = false, minScore = 52 } = filters;
    const candidates = await listProfiles({ q, category, gender, dangerous, sort: 'risk' });

    const scored = [];
    for (const profile of candidates) {
      let bestScore = 0;
      let matchedPhotoUrl = null;
      for (const photo of profile.photos) {
        if (!photo.dhash) continue;
        const score = computeVisualMatchScore(signature, {
          dhash: photo.dhash,
          colorVec: photo.colorVec
        });
        if (score > bestScore) {
          bestScore = score;
          matchedPhotoUrl = photo.url;
        }
      }
      if (bestScore >= minScore) {
        scored.push({
          ...profile,
          matchScore: bestScore,
          matchedPhotoUrl
        });
      }
    }

    scored.sort((a, b) => {
      if (b.matchScore !== a.matchScore) return b.matchScore - a.matchScore;
      return b.reportCount - a.reportCount;
    });

    return scored;
  }

  async function findMatchingProfiles({ name = '', age = null }) {
    await init();
    const norm = normalizeName(name);
    if (!norm || norm.length < 2) return [];

    const { rows } = await pool.query(
      `SELECT * FROM profiles
       WHERE moderation_status = 'approved'
         AND (normalized_name LIKE $1 OR aliases ILIKE $1)
       LIMIT 15`,
      [`%${norm}%`]
    );

    const hydrated = (await hydrateProfilesBatch(rows, false)).filter((p) => p.reportCount > 0);
    const matches = [];
    for (const summary of hydrated) {
      const ageDiff = age ? Math.abs(Number(age) - summary.age) : 0;
      if (!age || ageDiff <= 6) {
        matches.push(summary);
      }
    }
    return matches.slice(0, 5);
  }

  async function createReport(payload) {
    await init();
    const v = validateReportPayload(payload);

    // Sanitize all uploads in memory before opening transaction
    const sanitizedPhotos = [];
    for (const ph of v.photos) {
      if (!ph || !ph.dataUrl) continue;
      const sanitized = sanitizeUploadedFile(ph.dataUrl, 'photo');
      sanitizedPhotos.push({
        ...sanitized,
        filename: `${crypto.randomUUID()}${sanitized.ext}`,
        dhash: String(ph.dhash || '').slice(0, 128),
        colorVec: Array.isArray(ph.colorVec) ? ph.colorVec.slice(0, 64) : []
      });
    }

    const sanitizedProofs = [];
    for (const pr of v.proofs) {
      if (!pr || !pr.dataUrl) continue;
      const sanitized = sanitizeUploadedFile(pr.dataUrl, 'proof');
      sanitizedProofs.push({
        ...sanitized,
        filename: `${crypto.randomUUID()}${sanitized.ext}`,
        originalName: String(pr.originalName || 'evidence-file').slice(0, 140)
      });
    }

    const moderationStatus =
      v.forceStatus || ((await getModerationRequired()) ? 'pending' : 'approved');
    const now = new Date().toISOString();

    const client = await pool.connect();
    let profileId = v.existingProfileId;
    const reportId = crypto.randomUUID();

    try {
      await client.query('BEGIN');

      if (profileId) {
        const { rows } = await client.query('SELECT * FROM profiles WHERE id = $1 FOR UPDATE', [
          profileId
        ]);
        const existing = rows[0];
        if (!existing || existing.moderation_status === 'removed') {
          const err = new Error('Selected profile was not found.');
          err.statusCode = 404;
          throw err;
        }
        if (moderationStatus === 'approved') {
          const mergedAliases =
            v.cleanAliases && !existing.aliases.toLowerCase().includes(v.cleanAliases.toLowerCase())
              ? [existing.aliases, v.cleanAliases].filter(Boolean).join(', ')
              : existing.aliases;
          const mergedLocation = existing.location_hint || v.cleanLocation;
          const mergedGender = existing.gender || v.cleanGender;
          const mergedDesc =
            existing.physical_description && v.cleanPhysical && existing.physical_description !== v.cleanPhysical
              ? `${existing.physical_description}; ${v.cleanPhysical}`.slice(0, 1200)
              : existing.physical_description || v.cleanPhysical;

          await client.query(
            `UPDATE profiles
             SET age = $1, gender = $2, aliases = $3, location_hint = $4, physical_description = $5, updated_at = $6
             WHERE id = $7`,
            [v.numericAge, mergedGender, mergedAliases, mergedLocation, mergedDesc, now, profileId]
          );
        }
      } else {
        profileId = crypto.randomUUID();
        await client.query(
          `INSERT INTO profiles (
            id, name, normalized_name, aliases, age, gender, location_hint,
            physical_description, moderation_status, created_at, updated_at
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [
            profileId,
            v.cleanName,
            normalizeName(v.cleanName),
            v.cleanAliases,
            v.numericAge,
            v.cleanGender,
            v.cleanLocation,
            v.cleanPhysical,
            moderationStatus,
            now,
            now
          ]
        );
      }

      const reporterCode = `rep_${crypto.randomUUID().slice(0, 12)}`;
      await client.query(
        `INSERT INTO reports (
          id, profile_id, reporter_code, reporter_alias, reported_age,
          categories_json, statement, incident_date, location_hint, proof_note,
          moderation_status, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [
          reportId,
          profileId,
          reporterCode,
          v.cleanReporterAlias,
          v.numericAge,
          JSON.stringify(v.cleanCategories),
          v.cleanStatement,
          v.validIncidentDate,
          v.cleanLocation,
          v.cleanProofNote,
          moderationStatus,
          now
        ]
      );

      for (const saved of sanitizedPhotos) {
        await client.query(
          `INSERT INTO stored_files (filename, mime_type, data, byte_size, created_at)
           VALUES ($1, $2, $3, $4, $5)`,
          [saved.filename, saved.mimeType, saved.buffer, saved.size, now]
        );
        await client.query(
          `INSERT INTO profile_photos (id, profile_id, report_id, filename, mime_type, dhash, color_vec_json, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [
            crypto.randomUUID(),
            profileId,
            reportId,
            saved.filename,
            saved.mimeType,
            saved.dhash,
            JSON.stringify(saved.colorVec),
            now
          ]
        );
      }

      for (const saved of sanitizedProofs) {
        await client.query(
          `INSERT INTO stored_files (filename, mime_type, data, byte_size, created_at)
           VALUES ($1, $2, $3, $4, $5)`,
          [saved.filename, saved.mimeType, saved.buffer, saved.size, now]
        );
        await client.query(
          `INSERT INTO report_proofs (id, report_id, profile_id, filename, original_name, mime_type, file_size, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [
            crypto.randomUUID(),
            reportId,
            profileId,
            saved.filename,
            saved.originalName,
            saved.mimeType,
            saved.size,
            now
          ]
        );
      }

      await logAudit(
        client,
        moderationStatus === 'pending' ? 'REPORT_QUEUED' : 'REPORT_PUBLISHED',
        'report',
        reportId,
        'system',
        `Profile=${profileId}`
      );

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }

    return {
      reportId,
      moderationStatus,
      profile: moderationStatus === 'approved' ? await getProfileDetail(profileId) : null
    };
  }

  async function listPendingReports() {
    await init();
    const { rows } = await pool.query(
      `SELECT r.*, p.name AS profile_name, p.age AS profile_age, p.gender AS profile_gender,
              p.moderation_status AS profile_status
       FROM reports r
       JOIN profiles p ON p.id = r.profile_id
       WHERE r.moderation_status = 'pending'
       ORDER BY r.created_at ASC`
    );

    if (rows.length === 0) return [];
    const reportIds = rows.map((r) => r.id);
    const photosRes = await pool.query(
      'SELECT id, report_id, filename, mime_type FROM profile_photos WHERE report_id = ANY($1)',
      [reportIds]
    );
    const proofsRes = await pool.query(
      'SELECT id, report_id, filename, original_name, mime_type, file_size FROM report_proofs WHERE report_id = ANY($1)',
      [reportIds]
    );

    const photosMap = new Map();
    const proofsMap = new Map();
    for (const ph of photosRes.rows) {
      if (!photosMap.has(ph.report_id)) photosMap.set(ph.report_id, []);
      photosMap.get(ph.report_id).push({
        id: ph.id,
        url: `/api/uploads/${ph.filename}`,
        mimeType: ph.mime_type
      });
    }
    for (const pr of proofsRes.rows) {
      if (!proofsMap.has(pr.report_id)) proofsMap.set(pr.report_id, []);
      proofsMap.get(pr.report_id).push({
        id: pr.id,
        url: `/api/uploads/${pr.filename}`,
        originalName: pr.original_name,
        mimeType: pr.mime_type,
        fileSize: pr.file_size
      });
    }

    return rows.map((r) => ({
      id: r.id,
      profileId: r.profile_id,
      profileName: r.profile_name,
      profileAge: r.profile_age,
      profileGender: r.profile_gender,
      profileStatus: r.profile_status,
      reporterAlias: r.reporter_alias,
      reportedAge: r.reported_age,
      categories: safeJsonParse(r.categories_json, []),
      statement: r.statement,
      incidentDate: r.incident_date,
      locationHint: r.location_hint,
      proofNote: r.proof_note,
      createdAt: r.created_at,
      photos: photosMap.get(r.id) || [],
      proofs: proofsMap.get(r.id) || []
    }));
  }

  async function moderateReport(reportId, decision, moderator = 'moderator', notes = '') {
    await init();
    if (!['approved', 'rejected'].includes(decision)) {
      const err = new Error('Decision must be approved or rejected.');
      err.statusCode = 400;
      throw err;
    }

    const client = await pool.connect();
    let profileId;
    try {
      await client.query('BEGIN');
      const { rows } = await client.query('SELECT * FROM reports WHERE id = $1 FOR UPDATE', [
        reportId
      ]);
      const report = rows[0];
      if (!report) {
        const err = new Error('Report not found.');
        err.statusCode = 404;
        throw err;
      }
      profileId = report.profile_id;
      const now = new Date().toISOString();

      await client.query(
        `UPDATE reports SET moderation_status = $1, moderation_notes = $2, moderated_at = $3 WHERE id = $4`,
        [decision, String(notes || '').slice(0, 500), now, reportId]
      );

      if (decision === 'approved') {
        await client.query(
          `UPDATE profiles SET moderation_status = 'approved', updated_at = $1
           WHERE id = $2 AND moderation_status != 'removed'`,
          [now, profileId]
        );
      }

      await logAudit(
        client,
        decision === 'approved' ? 'REPORT_APPROVED' : 'REPORT_REJECTED',
        'report',
        reportId,
        moderator,
        notes
      );

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }

    return getProfileDetail(profileId, { includeUnapproved: true });
  }

  async function submitDispute({ profileId, reason, details, contactHint = '' }) {
    await init();
    const { rows } = await pool.query('SELECT id FROM profiles WHERE id = $1', [profileId]);
    if (!rows[0]) {
      const err = new Error('Profile not found.');
      err.statusCode = 404;
      throw err;
    }

    const cleanReason = String(reason || '').trim().slice(0, 120);
    const cleanDetails = String(details || '').trim().slice(0, 2000);
    if (cleanReason.length < 3 || cleanDetails.length < 10) {
      const err = new Error(
        'Please provide a reason and at least 10 characters of details for the takedown request.'
      );
      err.statusCode = 400;
      throw err;
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await pool.query(
      `INSERT INTO disputes (id, profile_id, reason, details, contact_hint, status, created_at)
       VALUES ($1, $2, $3, $4, $5, 'open', $6)`,
      [id, profileId, cleanReason, cleanDetails, String(contactHint || '').trim().slice(0, 160), now]
    );
    await logAudit(pool, 'DISPUTE_SUBMITTED', 'profile', profileId, 'public', cleanReason);
    return { id, profileId, status: 'open', createdAt: now };
  }

  async function listDisputes() {
    await init();
    const { rows } = await pool.query(
      `SELECT d.*, p.name AS profile_name, p.moderation_status AS profile_status
       FROM disputes d
       JOIN profiles p ON p.id = d.profile_id
       ORDER BY CASE WHEN d.status = 'open' THEN 0 ELSE 1 END, d.created_at DESC`
    );

    return rows.map((d) => ({
      id: d.id,
      profileId: d.profile_id,
      profileName: d.profile_name,
      profileStatus: d.profile_status,
      reason: d.reason,
      details: d.details,
      contactHint: d.contact_hint,
      status: d.status,
      resolutionNotes: d.resolution_notes,
      createdAt: d.created_at,
      resolvedAt: d.resolved_at
    }));
  }

  async function resolveDispute(disputeId, decision, moderator = 'moderator', notes = '') {
    await init();
    if (!['upheld_removed', 'dismissed'].includes(decision)) {
      const err = new Error('Decision must be upheld_removed or dismissed.');
      err.statusCode = 400;
      throw err;
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query('SELECT * FROM disputes WHERE id = $1 FOR UPDATE', [
        disputeId
      ]);
      const dispute = rows[0];
      if (!dispute) {
        const err = new Error('Dispute not found.');
        err.statusCode = 404;
        throw err;
      }
      const now = new Date().toISOString();
      await client.query(
        `UPDATE disputes SET status = $1, resolution_notes = $2, resolved_at = $3 WHERE id = $4`,
        [decision, String(notes || '').slice(0, 500), now, disputeId]
      );
      if (decision === 'upheld_removed') {
        await client.query(
          `UPDATE profiles SET moderation_status = 'removed', updated_at = $1 WHERE id = $2`,
          [now, dispute.profile_id]
        );
      }
      await logAudit(
        client,
        `DISPUTE_${decision.toUpperCase()}`,
        'dispute',
        disputeId,
        moderator,
        notes
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }

    return listDisputes();
  }

  async function setProfileModerationStatus(profileId, status, moderator = 'moderator', notes = '') {
    await init();
    if (!['approved', 'removed'].includes(status)) {
      const err = new Error('Status must be approved or removed.');
      err.statusCode = 400;
      throw err;
    }
    const { rows } = await pool.query('SELECT id FROM profiles WHERE id = $1', [profileId]);
    if (!rows[0]) {
      const err = new Error('Profile not found.');
      err.statusCode = 404;
      throw err;
    }

    const now = new Date().toISOString();
    await pool.query(
      'UPDATE profiles SET moderation_status = $1, updated_at = $2 WHERE id = $3',
      [status, now, profileId]
    );
    await logAudit(pool, `PROFILE_${status.toUpperCase()}`, 'profile', profileId, moderator, notes);
    return getProfileDetail(profileId, { includeUnapproved: true });
  }

  async function listAdminProfiles() {
    await init();
    const { rows } = await pool.query('SELECT * FROM profiles ORDER BY updated_at DESC LIMIT 250');
    return hydrateProfilesBatch(rows, true);
  }

  async function setModerationSetting(enabled, moderator = 'moderator') {
    await init();
    await pool.query(
      `INSERT INTO settings (key, value)
       VALUES ('require_moderation', $1)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
      [enabled ? 'true' : 'false']
    );
    await logAudit(pool, 'SETTING_MODERATION', 'settings', 'require_moderation', moderator, String(enabled));
    return getModerationRequired();
  }

  async function listAuditLogs(limit = 50) {
    await init();
    const { rows } = await pool.query(
      'SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1',
      [limit]
    );
    return rows;
  }

  async function getUploadRecord(filename) {
    await init();
    const photoMatch = await pool.query(
      `SELECT 1 FROM profile_photos ph
       JOIN reports r ON r.id = ph.report_id
       JOIN profiles p ON p.id = ph.profile_id
       WHERE ph.filename = $1 AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
       LIMIT 1`,
      [filename]
    );
    let accessible = photoMatch.rows.length > 0;
    if (!accessible) {
      const proofMatch = await pool.query(
        `SELECT 1 FROM report_proofs pr
         JOIN reports r ON r.id = pr.report_id
         JOIN profiles p ON p.id = pr.profile_id
         WHERE pr.filename = $1 AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
         LIMIT 1`,
        [filename]
      );
      accessible = proofMatch.rows.length > 0;
    }

    const fileRes = await pool.query(
      'SELECT filename, mime_type, data, byte_size FROM stored_files WHERE filename = $1',
      [filename]
    );
    const fileRow = fileRes.rows[0];
    if (!fileRow) return null;

    return {
      accessible,
      filename: fileRow.filename,
      mimeType: fileRow.mime_type,
      buffer: fileRow.data,
      size: fileRow.byte_size
    };
  }

  async function getStats() {
    await init();
    const allProfiles = await listProfiles({ sort: 'risk', limit: 200 });
    const totalReports = allProfiles.reduce((sum, p) => sum + p.reportCount, 0);
    const highlyDangerousCount = allProfiles.filter((p) => p.isHighlyDangerous).length;
    const categoryTotals = {
      Assault: 0,
      Rape: 0,
      'Domestic Violence': 0
    };
    for (const p of allProfiles) {
      for (const cat of VALID_CATEGORIES) {
        categoryTotals[cat] += p.categoryCounts[cat] || 0;
      }
    }
    const pendingRes = await pool.query(
      "SELECT COUNT(*)::int AS cnt FROM reports WHERE moderation_status = 'pending'"
    );

    return {
      totalProfiles: allProfiles.length,
      totalReports,
      highlyDangerousCount,
      pendingReportsCount: pendingRes.rows[0]?.cnt || 0,
      moderationRequired: await getModerationRequired(),
      categoryTotals
    };
  }

  // DB-backed sessions & rate limits for serverless concurrency
  async function createAdminSession(ttlMs = 8 * 60 * 60 * 1000) {
    await init();
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const expiresAt = Date.now() + ttlMs;
    await pool.query('DELETE FROM admin_sessions WHERE expires_at < $1', [Date.now()]);
    await pool.query(
      'INSERT INTO admin_sessions (token_hash, expires_at) VALUES ($1, $2)',
      [tokenHash, expiresAt]
    );
    return token;
  }

  async function verifyAdminSession(token) {
    if (!token) return false;
    await init();
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const { rows } = await pool.query(
      'SELECT expires_at FROM admin_sessions WHERE token_hash = $1',
      [tokenHash]
    );
    if (!rows[0] || Number(rows[0].expires_at) < Date.now()) {
      await pool.query('DELETE FROM admin_sessions WHERE token_hash = $1', [tokenHash]);
      return false;
    }
    return true;
  }

  async function checkRateLimit(bucketKey, limit, windowMs) {
    await init();
    const now = Date.now();
    const nextReset = now + windowMs;
    const { rows } = await pool.query(
      `INSERT INTO rate_limits (bucket_key, count, reset_at)
       VALUES ($1, 1, $2)
       ON CONFLICT (bucket_key) DO UPDATE SET
         count = CASE
           WHEN rate_limits.reset_at <= $3 THEN 1
           ELSE rate_limits.count + 1
         END,
         reset_at = CASE
           WHEN rate_limits.reset_at <= $3 THEN $2
           ELSE rate_limits.reset_at
         END
       RETURNING count, reset_at`,
      [bucketKey, nextReset, now]
    );
    const row = rows[0];
    const count = Number(row.count);
    const resetAt = Number(row.reset_at);
    return {
      allowed: count <= limit,
      remaining: Math.max(0, limit - count),
      retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000))
    };
  }

  async function seedIfEmpty() {
    await init();
    const { rows } = await pool.query('SELECT COUNT(*)::int AS cnt FROM profiles');
    if (rows[0].cnt > 0) return;

    const seeds = getSeedDefinitions();
    for (const seed of seeds) {
      const { buffer, signature } = generatePortraitPNG(seed.portraitStyle);
      const dataUrl = `data:image/png;base64,${buffer.toString('base64')}`;

      let profileId = null;
      for (let rIdx = 0; rIdx < seed.reports.length; rIdx++) {
        const rep = seed.reports[rIdx];
        const proofDataUrl = `data:text/plain;base64,${Buffer.from(
          `Corroborating Note (${rep.incidentDate}): ${rep.proofNote}\nReported Category: ${rep.categories.join(', ')}\n`,
          'utf8'
        ).toString('base64')}`;

        const created = await createReport({
          existingProfileId: profileId,
          name: seed.name,
          aliases: seed.aliases,
          age: rep.reportedAge,
          gender: seed.gender,
          locationHint: rep.locationHint,
          physicalDescription: seed.physicalDescription,
          categories: rep.categories,
          statement: rep.statement,
          incidentDate: rep.incidentDate,
          proofNote: rep.proofNote,
          reporterAlias: rep.reporterAlias,
          photos: rIdx === 0 ? [{ dataUrl, dhash: signature.dhash, colorVec: signature.colorVec }] : [],
          proofs: [{ dataUrl: proofDataUrl, originalName: `evidence-summary-${rIdx + 1}.txt` }],
          forceStatus: 'approved'
        });
        profileId = created.profile.id;
      }
    }
  }

  async function close() {
    await pool.end();
  }

  return {
    driver: 'postgres',
    VALID_CATEGORIES,
    init,
    close,
    listProfiles,
    getProfileDetail,
    searchByImage,
    findMatchingProfiles,
    createReport,
    getStats,
    seedIfEmpty,
    getModerationRequired,
    setModerationSetting,
    listPendingReports,
    moderateReport,
    submitDispute,
    listDisputes,
    resolveDispute,
    setProfileModerationStatus,
    listAdminProfiles,
    listAuditLogs,
    getUploadRecord,
    createAdminSession,
    verifyAdminSession,
    checkRateLimit
  };
}

function getSeedDefinitions() {
  return [
    {
      name: 'Marcus Vance',
      aliases: 'Marc V., M. Vance',
      age: 34,
      gender: 'Male',
      locationHint: 'Downtown / Metro East',
      physicalDescription: 'Approx. 6ft, dark curly hair, thin beard, often wears dark jackets.',
      portraitStyle: {
        bgTop: [55, 65, 81],
        bgBottom: [30, 41, 59],
        skin: [198, 145, 112],
        hair: [32, 24, 22],
        shirt: [30, 41, 59],
        accent: [185, 28, 28],
        hairStyle: 3,
        glasses: false,
        beard: true
      },
      reports: [
        {
          reporterAlias: 'Survivor #1042',
          reportedAge: 34,
          categories: ['Domestic Violence', 'Assault'],
          statement: 'Repeated physical intimidation, bruised wrists, and blocking doorways when trying to leave the apartment after arguments escalated.',
          incidentDate: '2026-09-14',
          locationHint: 'Metro East',
          proofNote: 'Hospital urgent care intake summary and threatening text messages saved.'
        },
        {
          reporterAlias: 'Survivor #2819',
          reportedAge: 33,
          categories: ['Assault', 'Domestic Violence'],
          statement: 'Grabbed and shoved against a hallway wall after I ended contact; continued showing up outside my workplace uninvited.',
          incidentDate: '2026-05-03',
          locationHint: 'Downtown',
          proofNote: 'Building lobby security timestamp & restraining order filing reference.'
        },
        {
          reporterAlias: 'Survivor #4107',
          reportedAge: 34,
          categories: ['Rape', 'Assault'],
          statement: 'Ignored clear verbal refusal after a social gathering and physically prevented me from leaving the room.',
          incidentDate: '2026-10-19',
          locationHint: 'Metro East',
          proofNote: 'Medical exam documentation on file.'
        }
      ]
    },
    {
      name: 'Daniel K. Mercer',
      aliases: 'Dan Mercer',
      age: 29,
      gender: 'Male',
      locationHint: 'Northside / University District',
      physicalDescription: '5ft 10in, short dark hair, rectangular glasses, medium build.',
      portraitStyle: {
        bgTop: [71, 85, 105],
        bgBottom: [39, 39, 42],
        skin: [228, 188, 162],
        hair: [48, 36, 28],
        shirt: [51, 65, 85],
        accent: [13, 148, 136],
        hairStyle: 1,
        glasses: true,
        beard: false
      },
      reports: [
        {
          reporterAlias: 'Survivor #3310',
          reportedAge: 29,
          categories: ['Rape'],
          statement: 'Offered a ride home after a campus event and assaulted me when I was unable to consent safely.',
          incidentDate: '2026-08-22',
          locationHint: 'University District',
          proofNote: 'Ride-share receipt and messages from the following morning.'
        },
        {
          reporterAlias: 'Survivor #5902',
          reportedAge: 28,
          categories: ['Assault', 'Rape'],
          statement: 'Pressured me aggressively after isolation at a private party and became physically forceful when I tried to leave.',
          incidentDate: '2026-03-11',
          locationHint: 'Northside',
          proofNote: 'Text screenshots confirming confrontation.'
        }
      ]
    },
    {
      name: 'Victor Alvarez',
      aliases: 'Vic A.',
      age: 41,
      gender: 'Male',
      locationHint: 'West Harbor',
      physicalDescription: 'Buzz cut, clean-shaven, stocky build, forearm tattoo.',
      portraitStyle: {
        bgTop: [63, 63, 70],
        bgBottom: [24, 24, 27],
        skin: [189, 138, 103],
        hair: [25, 22, 22],
        shirt: [68, 64, 60],
        accent: [217, 119, 6],
        hairStyle: 2,
        glasses: false,
        beard: false
      },
      reports: [
        {
          reporterAlias: 'Survivor #6174',
          reportedAge: 41,
          categories: ['Domestic Violence'],
          statement: 'Destroyed personal phone and keys to prevent me from calling for help, followed by physical violence during a 6-month relationship.',
          incidentDate: '2026-07-08',
          locationHint: 'West Harbor',
          proofNote: 'Repair receipt for smashed phone and neighbor witness statement.'
        }
      ]
    },
    {
      name: 'Julian Brooks',
      aliases: 'J. Brooks',
      age: 26,
      gender: 'Male',
      locationHint: 'Oakridge',
      physicalDescription: 'Tall, light brown hair, wears dark-rimmed glasses.',
      portraitStyle: {
        bgTop: [51, 65, 85],
        bgBottom: [15, 23, 42],
        skin: [235, 198, 174],
        hair: [110, 78, 48],
        shirt: [49, 46, 129],
        accent: [225, 29, 72],
        hairStyle: 0,
        glasses: true,
        beard: true
      },
      reports: [
        {
          reporterAlias: 'Survivor #7481',
          reportedAge: 26,
          categories: ['Assault'],
          statement: 'Struck me across the face in a parking structure after an argument and took my bag.',
          incidentDate: '2026-11-02',
          locationHint: 'Oakridge',
          proofNote: 'Police incident report number filed locally.'
        }
      ]
    }
  ];
}

module.exports = {
  createPostgresStore,
  getSeedDefinitions
};
