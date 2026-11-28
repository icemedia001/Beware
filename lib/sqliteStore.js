'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { computeVisualMatchScore, generatePortraitPNG } = require('./imageHash');
const { sanitizeUploadedFile } = require('./fileSecurity');
const { getSeedDefinitions } = require('./postgresStore');
const {
  VALID_CATEGORIES,
  normalizeName,
  safeJsonParse,
  validateReportPayload,
  buildProfileSummary
} = require('./validation');

function createSqliteStore(options = {}) {
  const dbPath = options.dbPath || path.join(__dirname, '..', 'data', 'beware.db');
  const uploadsDir = options.uploadsDir || path.join(__dirname, '..', 'uploads');

  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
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

    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL,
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
      created_at TEXT NOT NULL,
      FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_reports_profile ON reports(profile_id);

    CREATE TABLE IF NOT EXISTS profile_photos (
      id TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL,
      report_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      dhash TEXT NOT NULL DEFAULT '',
      color_vec_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
      FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_photos_profile ON profile_photos(profile_id);

    CREATE TABLE IF NOT EXISTS report_proofs (
      id TEXT PRIMARY KEY,
      report_id TEXT NOT NULL,
      profile_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
      FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_proofs_report ON report_proofs(report_id);

    CREATE TABLE IF NOT EXISTS disputes (
      id TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      details TEXT NOT NULL,
      contact_hint TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'open',
      resolution_notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      resolved_at TEXT NOT NULL DEFAULT '',
      FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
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
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rate_limits (
      bucket_key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      reset_at INTEGER NOT NULL
    );
  `);

  const profileCols = db.prepare('PRAGMA table_info(profiles)').all();
  if (!profileCols.some((c) => c.name === 'gender')) {
    db.exec("ALTER TABLE profiles ADD COLUMN gender TEXT NOT NULL DEFAULT '';");
  }
  if (!profileCols.some((c) => c.name === 'moderation_status')) {
    db.exec("ALTER TABLE profiles ADD COLUMN moderation_status TEXT NOT NULL DEFAULT 'approved';");
  }

  const reportCols = db.prepare('PRAGMA table_info(reports)').all();
  if (!reportCols.some((c) => c.name === 'moderation_status')) {
    db.exec("ALTER TABLE reports ADD COLUMN moderation_status TEXT NOT NULL DEFAULT 'approved';");
  }
  if (!reportCols.some((c) => c.name === 'moderation_notes')) {
    db.exec("ALTER TABLE reports ADD COLUMN moderation_notes TEXT NOT NULL DEFAULT '';");
  }
  if (!reportCols.some((c) => c.name === 'moderated_at')) {
    db.exec("ALTER TABLE reports ADD COLUMN moderated_at TEXT NOT NULL DEFAULT '';");
  }

  const defaultModeration =
    typeof options.requireModeration === 'boolean'
      ? options.requireModeration
      : process.env.REQUIRE_MODERATION !== 'false';
  const existingSetting = db
    .prepare("SELECT value FROM settings WHERE key = 'require_moderation'")
    .get();
  if (!existingSetting) {
    db.prepare("INSERT INTO settings (key, value) VALUES ('require_moderation', ?)").run(
      defaultModeration ? 'true' : 'false'
    );
  } else if (typeof options.requireModeration === 'boolean') {
    db.prepare("UPDATE settings SET value = ? WHERE key = 'require_moderation'").run(
      options.requireModeration ? 'true' : 'false'
    );
  }

  async function init() {}

  function logAudit(action, targetType, targetId, moderator = 'moderator', notes = '') {
    db.prepare(
      `INSERT INTO audit_logs (id, action, target_type, target_id, moderator, notes, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(
      crypto.randomUUID(),
      action,
      targetType,
      targetId,
      String(moderator || 'moderator').slice(0, 80),
      String(notes || '').slice(0, 500),
      new Date().toISOString()
    );
  }

  async function getModerationRequired() {
    const row = db
      .prepare("SELECT value FROM settings WHERE key = 'require_moderation'")
      .get();
    return row ? row.value === 'true' : true;
  }

  function hydrateProfilesBatch(profileRows, includeUnapproved = false) {
    if (profileRows.length === 0) return [];
    const ids = profileRows.map((p) => p.id);
    const placeholders = ids.map(() => '?').join(',');
    const statusJoin = includeUnapproved ? '' : "AND r.moderation_status = 'approved'";

    const reports = db
      .prepare(
        `SELECT r.* FROM reports r WHERE r.profile_id IN (${placeholders}) ${statusJoin} ORDER BY r.created_at DESC`
      )
      .all(...ids);

    const photos = includeUnapproved
      ? db
          .prepare(
            `SELECT id, profile_id, report_id, filename, mime_type, dhash, color_vec_json, created_at
             FROM profile_photos WHERE profile_id IN (${placeholders}) ORDER BY created_at ASC`
          )
          .all(...ids)
      : db
          .prepare(
            `SELECT p.id, p.profile_id, p.report_id, p.filename, p.mime_type, p.dhash, p.color_vec_json, p.created_at
             FROM profile_photos p
             JOIN reports r ON r.id = p.report_id
             WHERE p.profile_id IN (${placeholders}) AND r.moderation_status = 'approved'
             ORDER BY p.created_at ASC`
          )
          .all(...ids);

    const proofs = includeUnapproved
      ? db
          .prepare(
            `SELECT id, profile_id, report_id, filename, original_name, mime_type, file_size, created_at
             FROM report_proofs WHERE profile_id IN (${placeholders}) ORDER BY created_at DESC`
          )
          .all(...ids)
      : db
          .prepare(
            `SELECT pr.id, pr.profile_id, pr.report_id, pr.filename, pr.original_name, pr.mime_type, pr.file_size, pr.created_at
             FROM report_proofs pr
             JOIN reports r ON r.id = pr.report_id
             WHERE pr.profile_id IN (${placeholders}) AND r.moderation_status = 'approved'
             ORDER BY pr.created_at DESC`
          )
          .all(...ids);

    const reportsMap = new Map();
    const photosMap = new Map();
    const proofsMap = new Map();

    for (const r of reports) {
      if (!reportsMap.has(r.profile_id)) reportsMap.set(r.profile_id, []);
      reportsMap.get(r.profile_id).push(r);
    }
    for (const ph of photos) {
      if (!photosMap.has(ph.profile_id)) photosMap.set(ph.profile_id, []);
      photosMap.get(ph.profile_id).push(ph);
    }
    for (const pr of proofs) {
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
      const like = `%${q.trim().toLowerCase()}%`;
      conditions.push(
        '(LOWER(name) LIKE ? OR LOWER(aliases) LIKE ? OR LOWER(location_hint) LIKE ? OR LOWER(physical_description) LIKE ? OR LOWER(gender) LIKE ?)'
      );
      params.push(like, like, like, like, like);
    }

    if (gender && gender !== 'ALL') {
      conditions.push('LOWER(gender) = LOWER(?)');
      params.push(gender.trim());
    }

    const rows = db
      .prepare(`SELECT * FROM profiles WHERE ${conditions.join(' AND ')}`)
      .all(...params);
    let results = hydrateProfilesBatch(rows, false).filter((p) => p.reportCount > 0);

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
    const includeUnapproved = optionsDetail.includeUnapproved === true;
    const profileRow = includeUnapproved
      ? db.prepare('SELECT * FROM profiles WHERE id = ?').get(id)
      : db.prepare("SELECT * FROM profiles WHERE id = ? AND moderation_status = 'approved'").get(id);
    if (!profileRow) return null;

    const statusClause = includeUnapproved ? '' : "AND moderation_status = 'approved'";
    const reports = db
      .prepare(`SELECT * FROM reports WHERE profile_id = ? ${statusClause} ORDER BY created_at DESC`)
      .all(id);
    if (!includeUnapproved && reports.length === 0) return null;

    const proofs = includeUnapproved
      ? db.prepare('SELECT * FROM report_proofs WHERE profile_id = ? ORDER BY created_at DESC').all(id)
      : db
          .prepare(
            `SELECT pr.* FROM report_proofs pr
             JOIN reports r ON r.id = pr.report_id
             WHERE pr.profile_id = ? AND r.moderation_status = 'approved'
             ORDER BY pr.created_at DESC`
          )
          .all(id);
    const photos = includeUnapproved
      ? db.prepare('SELECT * FROM profile_photos WHERE profile_id = ? ORDER BY created_at ASC').all(id)
      : db
          .prepare(
            `SELECT p.* FROM profile_photos p
             JOIN reports r ON r.id = p.report_id
             WHERE p.profile_id = ? AND r.moderation_status = 'approved'
             ORDER BY p.created_at ASC`
          )
          .all(id);

    const summary = buildProfileSummary(profileRow, reports, photos, proofs);

    const proofsByReport = new Map();
    for (const p of proofs) {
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
    for (const ph of photos) {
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
    const norm = normalizeName(name);
    if (!norm || norm.length < 2) return [];
    const like = `%${norm}%`;
    const rows = db
      .prepare(
        `SELECT * FROM profiles
         WHERE moderation_status = 'approved'
           AND (normalized_name LIKE ? OR LOWER(aliases) LIKE ?)
         LIMIT 15`
      )
      .all(like, like);

    const hydrated = hydrateProfilesBatch(rows, false).filter((p) => p.reportCount > 0);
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
    const v = validateReportPayload(payload);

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
    const writtenFiles = [];
    let profileId = v.existingProfileId;
    const reportId = crypto.randomUUID();

    db.exec('BEGIN IMMEDIATE');
    try {
      if (profileId) {
        const existing = db.prepare('SELECT * FROM profiles WHERE id = ?').get(profileId);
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

          db.prepare(
            `UPDATE profiles
             SET age = ?, gender = ?, aliases = ?, location_hint = ?, physical_description = ?, updated_at = ?
             WHERE id = ?`
          ).run(v.numericAge, mergedGender, mergedAliases, mergedLocation, mergedDesc, now, profileId);
        }
      } else {
        profileId = crypto.randomUUID();
        db.prepare(
          `INSERT INTO profiles (
            id, name, normalized_name, aliases, age, gender, location_hint,
            physical_description, moderation_status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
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
        );
      }

      const reporterCode = `rep_${crypto.randomUUID().slice(0, 12)}`;
      db.prepare(
        `INSERT INTO reports (
          id, profile_id, reporter_code, reporter_alias, reported_age,
          categories_json, statement, incident_date, location_hint, proof_note,
          moderation_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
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
      );

      for (const saved of sanitizedPhotos) {
        const dest = path.join(uploadsDir, saved.filename);
        fs.writeFileSync(dest, saved.buffer);
        writtenFiles.push(dest);
        db.prepare(
          `INSERT INTO profile_photos (id, profile_id, report_id, filename, mime_type, dhash, color_vec_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          crypto.randomUUID(),
          profileId,
          reportId,
          saved.filename,
          saved.mimeType,
          saved.dhash,
          JSON.stringify(saved.colorVec),
          now
        );
      }

      for (const saved of sanitizedProofs) {
        const dest = path.join(uploadsDir, saved.filename);
        fs.writeFileSync(dest, saved.buffer);
        writtenFiles.push(dest);
        db.prepare(
          `INSERT INTO report_proofs (id, report_id, profile_id, filename, original_name, mime_type, file_size, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          crypto.randomUUID(),
          reportId,
          profileId,
          saved.filename,
          saved.originalName,
          saved.mimeType,
          saved.size,
          now
        );
      }

      logAudit(
        moderationStatus === 'pending' ? 'REPORT_QUEUED' : 'REPORT_PUBLISHED',
        'report',
        reportId,
        'system',
        `Profile=${profileId}`
      );

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      for (const f of writtenFiles) {
        try {
          if (fs.existsSync(f)) fs.unlinkSync(f);
        } catch {
          // ignore cleanup failure
        }
      }
      throw err;
    }

    return {
      reportId,
      moderationStatus,
      profile: moderationStatus === 'approved' ? await getProfileDetail(profileId) : null
    };
  }

  async function listPendingReports() {
    const rows = db
      .prepare(
        `SELECT r.*, p.name AS profile_name, p.age AS profile_age, p.gender AS profile_gender,
                p.moderation_status AS profile_status
         FROM reports r
         JOIN profiles p ON p.id = r.profile_id
         WHERE r.moderation_status = 'pending'
         ORDER BY r.created_at ASC`
      )
      .all();

    return rows.map((r) => {
      const photos = db
        .prepare('SELECT id, filename, mime_type FROM profile_photos WHERE report_id = ?')
        .all(r.id);
      const proofs = db
        .prepare('SELECT id, filename, original_name, mime_type, file_size FROM report_proofs WHERE report_id = ?')
        .all(r.id);

      return {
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
        photos: photos.map((ph) => ({ id: ph.id, url: `/api/uploads/${ph.filename}`, mimeType: ph.mime_type })),
        proofs: proofs.map((pr) => ({
          id: pr.id,
          url: `/api/uploads/${pr.filename}`,
          originalName: pr.original_name,
          mimeType: pr.mime_type,
          fileSize: pr.file_size
        }))
      };
    });
  }

  async function moderateReport(reportId, decision, moderator = 'moderator', notes = '') {
    if (!['approved', 'rejected'].includes(decision)) {
      const err = new Error('Decision must be approved or rejected.');
      err.statusCode = 400;
      throw err;
    }

    const report = db.prepare('SELECT * FROM reports WHERE id = ?').get(reportId);
    if (!report) {
      const err = new Error('Report not found.');
      err.statusCode = 404;
      throw err;
    }

    const now = new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `UPDATE reports SET moderation_status = ?, moderation_notes = ?, moderated_at = ? WHERE id = ?`
      ).run(decision, String(notes || '').slice(0, 500), now, reportId);

      if (decision === 'approved') {
        db.prepare(
          `UPDATE profiles SET moderation_status = 'approved', updated_at = ?
           WHERE id = ? AND moderation_status != 'removed'`
        ).run(now, report.profile_id);
      }

      logAudit(
        decision === 'approved' ? 'REPORT_APPROVED' : 'REPORT_REJECTED',
        'report',
        reportId,
        moderator,
        notes
      );
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return getProfileDetail(report.profile_id, { includeUnapproved: true });
  }

  async function submitDispute({ profileId, reason, details, contactHint = '' }) {
    const profile = db.prepare('SELECT id FROM profiles WHERE id = ?').get(profileId);
    if (!profile) {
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
    db.prepare(
      `INSERT INTO disputes (id, profile_id, reason, details, contact_hint, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'open', ?)`
    ).run(id, profileId, cleanReason, cleanDetails, String(contactHint || '').trim().slice(0, 160), now);

    logAudit('DISPUTE_SUBMITTED', 'profile', profileId, 'public', cleanReason);
    return { id, profileId, status: 'open', createdAt: now };
  }

  async function listDisputes() {
    const rows = db
      .prepare(
        `SELECT d.*, p.name AS profile_name, p.moderation_status AS profile_status
         FROM disputes d
         JOIN profiles p ON p.id = d.profile_id
         ORDER BY CASE WHEN d.status = 'open' THEN 0 ELSE 1 END, d.created_at DESC`
      )
      .all();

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
    if (!['upheld_removed', 'dismissed'].includes(decision)) {
      const err = new Error('Decision must be upheld_removed or dismissed.');
      err.statusCode = 400;
      throw err;
    }

    const dispute = db.prepare('SELECT * FROM disputes WHERE id = ?').get(disputeId);
    if (!dispute) {
      const err = new Error('Dispute not found.');
      err.statusCode = 404;
      throw err;
    }

    const now = new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `UPDATE disputes SET status = ?, resolution_notes = ?, resolved_at = ? WHERE id = ?`
      ).run(decision, String(notes || '').slice(0, 500), now, disputeId);

      if (decision === 'upheld_removed') {
        db.prepare("UPDATE profiles SET moderation_status = 'removed', updated_at = ? WHERE id = ?").run(
          now,
          dispute.profile_id
        );
      }

      logAudit(`DISPUTE_${decision.toUpperCase()}`, 'dispute', disputeId, moderator, notes);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return listDisputes();
  }

  async function setProfileModerationStatus(profileId, status, moderator = 'moderator', notes = '') {
    if (!['approved', 'removed'].includes(status)) {
      const err = new Error('Status must be approved or removed.');
      err.statusCode = 400;
      throw err;
    }
    const profile = db.prepare('SELECT id FROM profiles WHERE id = ?').get(profileId);
    if (!profile) {
      const err = new Error('Profile not found.');
      err.statusCode = 404;
      throw err;
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE profiles SET moderation_status = ?, updated_at = ? WHERE id = ?').run(
      status,
      now,
      profileId
    );
    logAudit(`PROFILE_${status.toUpperCase()}`, 'profile', profileId, moderator, notes);
    return getProfileDetail(profileId, { includeUnapproved: true });
  }

  async function listAdminProfiles() {
    const rows = db.prepare('SELECT * FROM profiles ORDER BY updated_at DESC LIMIT 250').all();
    return hydrateProfilesBatch(rows, true);
  }

  async function setModerationSetting(enabled, moderator = 'moderator') {
    db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('require_moderation', ?)").run(
      enabled ? 'true' : 'false'
    );
    logAudit('SETTING_MODERATION', 'settings', 'require_moderation', moderator, String(enabled));
    return getModerationRequired();
  }

  async function listAuditLogs(limit = 50) {
    return db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?').all(limit);
  }

  async function getUploadRecord(filename) {
    const safeName = path.basename(filename);
    const filePath = path.join(uploadsDir, safeName);
    if (!filePath.startsWith(uploadsDir) || !fs.existsSync(filePath)) {
      return null;
    }

    const photoMatch = db
      .prepare(
        `SELECT mime_type FROM profile_photos ph
         JOIN reports r ON r.id = ph.report_id
         JOIN profiles p ON p.id = ph.profile_id
         WHERE ph.filename = ? AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
         LIMIT 1`
      )
      .get(safeName);

    const proofMatch = !photoMatch
      ? db
          .prepare(
            `SELECT mime_type FROM report_proofs pr
             JOIN reports r ON r.id = pr.report_id
             JOIN profiles p ON p.id = pr.profile_id
             WHERE pr.filename = ? AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
             LIMIT 1`
          )
          .get(safeName)
      : null;

    const accessible = Boolean(photoMatch || proofMatch);
    const buffer = fs.readFileSync(filePath);
    return {
      accessible,
      filename: safeName,
      mimeType: photoMatch?.mime_type || proofMatch?.mime_type || null,
      buffer,
      size: buffer.length
    };
  }

  async function getStats() {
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
    const pendingRow = db
      .prepare("SELECT COUNT(*) AS cnt FROM reports WHERE moderation_status = 'pending'")
      .get();

    return {
      totalProfiles: allProfiles.length,
      totalReports,
      highlyDangerousCount,
      pendingReportsCount: pendingRow ? pendingRow.cnt : 0,
      moderationRequired: await getModerationRequired(),
      categoryTotals
    };
  }

  async function createAdminSession(ttlMs = 8 * 60 * 60 * 1000) {
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const expiresAt = Date.now() + ttlMs;
    db.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').run(Date.now());
    db.prepare('INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)').run(
      tokenHash,
      expiresAt
    );
    return token;
  }

  async function verifyAdminSession(token) {
    if (!token) return false;
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const row = db
      .prepare('SELECT expires_at FROM admin_sessions WHERE token_hash = ?')
      .get(tokenHash);
    if (!row || Number(row.expires_at) < Date.now()) {
      db.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(tokenHash);
      return false;
    }
    return true;
  }

  async function checkRateLimit(bucketKey, limit, windowMs) {
    const now = Date.now();
    const nextReset = now + windowMs;
    const existing = db
      .prepare('SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?')
      .get(bucketKey);

    let count;
    let resetAt;
    if (!existing || Number(existing.reset_at) <= now) {
      count = 1;
      resetAt = nextReset;
      db.prepare(
        'INSERT OR REPLACE INTO rate_limits (bucket_key, count, reset_at) VALUES (?, ?, ?)'
      ).run(bucketKey, count, resetAt);
    } else {
      count = Number(existing.count) + 1;
      resetAt = Number(existing.reset_at);
      db.prepare('UPDATE rate_limits SET count = ? WHERE bucket_key = ?').run(count, bucketKey);
    }

    return {
      allowed: count <= limit,
      remaining: Math.max(0, limit - count),
      retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000))
    };
  }

  async function seedIfEmpty() {
    const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM profiles').get();
    if (countRow.cnt > 0) return;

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
    db.close();
  }

  return {
    driver: 'sqlite',
    db,
    uploadsDir,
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

module.exports = {
  createSqliteStore
};
