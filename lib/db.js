'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { computeVisualMatchScore, generatePortraitPNG } = require('./imageHash');
const { sanitizeUploadedFile } = require('./fileSecurity');

const VALID_CATEGORIES = ['Assault', 'Rape', 'Domestic Violence'];

function normalizeName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

function getTodayLocalYYYYMMDD() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function validateIncidentDate(dateStr) {
  const clean = String(dateStr || '').trim();
  if (!clean) return '';

  if (!/^\d{4}-\d{2}-\d{2}$/.test(clean)) {
    const err = new Error('Incident date must be in YYYY-MM-DD format.');
    err.statusCode = 400;
    throw err;
  }

  const [y, m, d] = clean.split('-').map(Number);
  const parsed = new Date(Date.UTC(y, m - 1, d));
  if (
    parsed.getUTCFullYear() !== y ||
    parsed.getUTCMonth() + 1 !== m ||
    parsed.getUTCDate() !== d
  ) {
    const err = new Error('Incident date is not a valid calendar date.');
    err.statusCode = 400;
    throw err;
  }

  const today = getTodayLocalYYYYMMDD();
  if (clean > today) {
    const err = new Error('Incident date cannot be in the future.');
    err.statusCode = 400;
    throw err;
  }

  return clean;
}

function createDatabase(options = {}) {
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
  `);

  // Safe migrations for existing databases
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

  // Initialize moderation setting if absent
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

  function safeJsonParse(str, fallback) {
    try {
      return JSON.parse(str);
    } catch {
      return fallback;
    }
  }

  function getModerationRequired() {
    const row = db
      .prepare("SELECT value FROM settings WHERE key = 'require_moderation'")
      .get();
    return row ? row.value === 'true' : true;
  }

  function logAudit(action, targetType, targetId, moderator = 'moderator', notes = '') {
    db.prepare(`
      INSERT INTO audit_logs (id, action, target_type, target_id, moderator, notes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      crypto.randomUUID(),
      action,
      targetType,
      targetId,
      String(moderator || 'moderator').slice(0, 80),
      String(notes || '').slice(0, 500),
      new Date().toISOString()
    );
  }

  function saveSanitizedUpload(dataUrlOrBase64, kind) {
    const sanitized = sanitizeUploadedFile(dataUrlOrBase64, kind);
    const filename = `${crypto.randomUUID()}${sanitized.ext}`;
    fs.writeFileSync(path.join(uploadsDir, filename), sanitized.buffer);
    return {
      filename,
      mimeType: sanitized.mimeType,
      size: sanitized.size
    };
  }

  function hydrateProfileSummary(profileRow, includeUnapproved = false) {
    const statusFilter = includeUnapproved ? '' : "AND r.moderation_status = 'approved'";
    const reports = db
      .prepare(
        `SELECT r.* FROM reports r WHERE r.profile_id = ? ${statusFilter} ORDER BY r.created_at DESC`
      )
      .all(profileRow.id);

    const photos = includeUnapproved
      ? db
          .prepare(
            'SELECT id, report_id, filename, mime_type, dhash, color_vec_json, created_at FROM profile_photos WHERE profile_id = ? ORDER BY created_at ASC'
          )
          .all(profileRow.id)
      : db
          .prepare(
            `SELECT p.id, p.report_id, p.filename, p.mime_type, p.dhash, p.color_vec_json, p.created_at
             FROM profile_photos p
             JOIN reports r ON r.id = p.report_id
             WHERE p.profile_id = ? AND r.moderation_status = 'approved'
             ORDER BY p.created_at ASC`
          )
          .all(profileRow.id);

    const proofs = includeUnapproved
      ? db
          .prepare(
            'SELECT id, report_id, filename, original_name, mime_type, file_size, created_at FROM report_proofs WHERE profile_id = ? ORDER BY created_at DESC'
          )
          .all(profileRow.id)
      : db
          .prepare(
            `SELECT pr.id, pr.report_id, pr.filename, pr.original_name, pr.mime_type, pr.file_size, pr.created_at
             FROM report_proofs pr
             JOIN reports r ON r.id = pr.report_id
             WHERE pr.profile_id = ? AND r.moderation_status = 'approved'
             ORDER BY pr.created_at DESC`
          )
          .all(profileRow.id);

    const categoryCounts = {
      Assault: 0,
      Rape: 0,
      'Domestic Violence': 0
    };
    const distinctReporters = new Set();

    for (const r of reports) {
      distinctReporters.add(r.reporter_code);
      const cats = safeJsonParse(r.categories_json, []);
      for (const c of cats) {
        if (Object.prototype.hasOwnProperty.call(categoryCounts, c)) {
          categoryCounts[c] += 1;
        }
      }
    }

    const categories = Object.keys(categoryCounts).filter((c) => categoryCounts[c] > 0);
    const reportCount = reports.length;
    const reporterCount = distinctReporters.size;
    const isHighlyDangerous = reportCount >= 2;

    return {
      id: profileRow.id,
      name: profileRow.name,
      aliases: profileRow.aliases,
      age: profileRow.age,
      gender: profileRow.gender || '',
      locationHint: profileRow.location_hint,
      physicalDescription: profileRow.physical_description,
      moderationStatus: profileRow.moderation_status || 'approved',
      createdAt: profileRow.created_at,
      updatedAt: profileRow.updated_at,
      reportCount,
      reporterCount,
      isHighlyDangerous,
      dangerStatus: isHighlyDangerous ? 'HIGHLY DANGEROUS' : 'REPORTED',
      categories,
      categoryCounts,
      proofCount: proofs.length + reports.filter((r) => r.proof_note && r.proof_note.trim().length > 0).length,
      photos: photos.map((p) => ({
        id: p.id,
        url: `/api/uploads/${p.filename}`,
        mimeType: p.mime_type,
        dhash: p.dhash,
        colorVec: safeJsonParse(p.color_vec_json, [])
      })),
      latestStatement: reports[0]?.statement || ''
    };
  }

  function getProfileDetail(id, optionsDetail = {}) {
    const includeUnapproved = optionsDetail.includeUnapproved === true;
    const profileRow = includeUnapproved
      ? db.prepare('SELECT * FROM profiles WHERE id = ?').get(id)
      : db.prepare("SELECT * FROM profiles WHERE id = ? AND moderation_status = 'approved'").get(id);
    if (!profileRow) return null;

    const summary = hydrateProfileSummary(profileRow, includeUnapproved);
    if (!includeUnapproved && summary.reportCount === 0) return null;

    const statusClause = includeUnapproved ? '' : "AND moderation_status = 'approved'";
    const reports = db
      .prepare(`SELECT * FROM reports WHERE profile_id = ? ${statusClause} ORDER BY created_at DESC`)
      .all(id);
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

  function listProfiles(filters = {}) {
    const { q = '', category = '', gender = '', dangerous = false, sort = 'risk' } = filters;
    const rows = db
      .prepare("SELECT * FROM profiles WHERE moderation_status = 'approved'")
      .all();
    let results = rows
      .map((row) => hydrateProfileSummary(row, false))
      .filter((p) => p.reportCount > 0);

    if (q && q.trim()) {
      const needle = q.trim().toLowerCase();
      results = results.filter((p) => {
        return (
          p.name.toLowerCase().includes(needle) ||
          p.aliases.toLowerCase().includes(needle) ||
          p.locationHint.toLowerCase().includes(needle) ||
          p.physicalDescription.toLowerCase().includes(needle) ||
          p.gender.toLowerCase().includes(needle)
        );
      });
    }

    if (category && category !== 'ALL') {
      results = results.filter((p) => p.categories.includes(category));
    }

    if (gender && gender !== 'ALL') {
      const gNeedle = gender.trim().toLowerCase();
      results = results.filter((p) => p.gender.toLowerCase() === gNeedle);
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

    return results;
  }

  function searchByImage(signature, filters = {}) {
    if (!signature || !signature.dhash) {
      return [];
    }
    const { q = '', category = '', gender = 'ALL', dangerous = false, minScore = 52 } = filters;
    const candidates = listProfiles({ q, category, gender, dangerous, sort: 'risk' });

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

  function findMatchingProfiles({ name = '', age = null }) {
    const norm = normalizeName(name);
    if (!norm || norm.length < 2) return [];
    const rows = db
      .prepare("SELECT * FROM profiles WHERE moderation_status = 'approved'")
      .all();
    const matches = [];
    for (const row of rows) {
      const nameMatch =
        row.normalized_name === norm ||
        row.normalized_name.includes(norm) ||
        norm.includes(row.normalized_name) ||
        row.aliases.toLowerCase().includes(norm);
      if (!nameMatch) continue;
      const summary = hydrateProfileSummary(row, false);
      if (summary.reportCount === 0) continue;
      const ageDiff = age ? Math.abs(Number(age) - row.age) : 0;
      if (!age || ageDiff <= 6) {
        matches.push(summary);
      }
    }
    return matches.slice(0, 5);
  }

  function createReport(payload) {
    const {
      existingProfileId = null,
      name = '',
      aliases = '',
      age,
      gender = '',
      locationHint = '',
      physicalDescription = '',
      categories = [],
      statement = '',
      incidentDate = '',
      proofNote = '',
      reporterAlias = '',
      photos = [],
      proofs = [],
      forceStatus = null
    } = payload;

    const cleanCategories = Array.isArray(categories)
      ? categories.filter((c) => VALID_CATEGORIES.includes(c))
      : [];

    if (cleanCategories.length === 0) {
      const err = new Error('Please select at least one category (Assault, Rape, or Domestic Violence).');
      err.statusCode = 400;
      throw err;
    }

    const numericAge = Number(age);
    if (!Number.isFinite(numericAge) || numericAge < 14 || numericAge > 110) {
      const err = new Error('Please enter a valid age between 14 and 110.');
      err.statusCode = 400;
      throw err;
    }

    const cleanStatement = String(statement || '').trim().slice(0, 5000);
    if (cleanStatement.length < 10) {
      const err = new Error('Please provide a brief description of what happened (at least 10 characters).');
      err.statusCode = 400;
      throw err;
    }

    const validIncidentDate = validateIncidentDate(incidentDate);

    if (Array.isArray(photos) && photos.length > 5) {
      const err = new Error('Maximum of 5 abuser pictures allowed per report.');
      err.statusCode = 400;
      throw err;
    }
    if (Array.isArray(proofs) && proofs.length > 5) {
      const err = new Error('Maximum of 5 proof files allowed per report.');
      err.statusCode = 400;
      throw err;
    }

    // Validate & sanitize all uploads BEFORE mutating the database
    const sanitizedPhotos = [];
    if (Array.isArray(photos)) {
      for (const ph of photos) {
        if (!ph || !ph.dataUrl) continue;
        const saved = saveSanitizedUpload(ph.dataUrl, 'photo');
        sanitizedPhotos.push({
          ...saved,
          dhash: String(ph.dhash || '').slice(0, 128),
          colorVec: Array.isArray(ph.colorVec) ? ph.colorVec.slice(0, 64) : []
        });
      }
    }

    const sanitizedProofs = [];
    if (Array.isArray(proofs)) {
      for (const pr of proofs) {
        if (!pr || !pr.dataUrl) continue;
        const saved = saveSanitizedUpload(pr.dataUrl, 'proof');
        sanitizedProofs.push({
          ...saved,
          originalName: String(pr.originalName || 'evidence-file').slice(0, 140)
        });
      }
    }

    const moderationStatus =
      forceStatus || (getModerationRequired() ? 'pending' : 'approved');

    const now = new Date().toISOString();
    let profileId = existingProfileId;

    if (profileId) {
      const existing = db.prepare('SELECT * FROM profiles WHERE id = ?').get(profileId);
      if (!existing || existing.moderation_status === 'removed') {
        const err = new Error('Selected profile was not found.');
        err.statusCode = 404;
        throw err;
      }
      if (moderationStatus === 'approved') {
        const mergedAliases =
          aliases && !existing.aliases.toLowerCase().includes(aliases.trim().toLowerCase())
            ? [existing.aliases, aliases.trim().slice(0, 160)].filter(Boolean).join(', ')
            : existing.aliases;
        const mergedLocation = existing.location_hint || String(locationHint || '').trim().slice(0, 120);
        const mergedGender = existing.gender || String(gender || '').trim().slice(0, 60);
        const newDesc = String(physicalDescription || '').trim().slice(0, 1000);
        const mergedDesc =
          existing.physical_description && newDesc && existing.physical_description !== newDesc
            ? `${existing.physical_description}; ${newDesc}`.slice(0, 1200)
            : existing.physical_description || newDesc;

        db.prepare(`
          UPDATE profiles
          SET age = ?, gender = ?, aliases = ?, location_hint = ?, physical_description = ?, updated_at = ?
          WHERE id = ?
        `).run(numericAge, mergedGender, mergedAliases, mergedLocation, mergedDesc, now, profileId);
      }
    } else {
      const cleanName = String(name || '').trim().slice(0, 120);
      if (cleanName.length < 2) {
        const err = new Error("Please enter the abuser's name.");
        err.statusCode = 400;
        throw err;
      }
      profileId = crypto.randomUUID();
      db.prepare(`
        INSERT INTO profiles (
          id, name, normalized_name, aliases, age, gender, location_hint,
          physical_description, moderation_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        profileId,
        cleanName,
        normalizeName(cleanName),
        String(aliases || '').trim().slice(0, 160),
        numericAge,
        String(gender || '').trim().slice(0, 60),
        String(locationHint || '').trim().slice(0, 120),
        String(physicalDescription || '').trim().slice(0, 1000),
        moderationStatus,
        now,
        now
      );
    }

    const reportId = crypto.randomUUID();
    const reporterCode = `rep_${crypto.randomUUID().slice(0, 12)}`;
    const cleanAlias =
      String(reporterAlias || '').trim().slice(0, 80) ||
      `Anonymous Survivor #${Math.floor(1000 + Math.random() * 9000)}`;

    db.prepare(`
      INSERT INTO reports (
        id, profile_id, reporter_code, reporter_alias, reported_age,
        categories_json, statement, incident_date, location_hint, proof_note,
        moderation_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      reportId,
      profileId,
      reporterCode,
      cleanAlias,
      numericAge,
      JSON.stringify(cleanCategories),
      cleanStatement,
      validIncidentDate,
      String(locationHint || '').trim().slice(0, 120),
      String(proofNote || '').trim().slice(0, 500),
      moderationStatus,
      now
    );

    for (const saved of sanitizedPhotos) {
      db.prepare(`
        INSERT INTO profile_photos (id, profile_id, report_id, filename, mime_type, dhash, color_vec_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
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
      db.prepare(`
        INSERT INTO report_proofs (id, report_id, profile_id, filename, original_name, mime_type, file_size, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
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

    return {
      reportId,
      moderationStatus,
      profile: moderationStatus === 'approved' ? getProfileDetail(profileId) : null
    };
  }

  // --- Moderation, Disputes, and Audit Logs ---

  function listPendingReports() {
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

  function moderateReport(reportId, decision, moderator = 'moderator', notes = '') {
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
    db.prepare(`
      UPDATE reports
      SET moderation_status = ?, moderation_notes = ?, moderated_at = ?
      WHERE id = ?
    `).run(decision, String(notes || '').slice(0, 500), now, reportId);

    if (decision === 'approved') {
      db.prepare(`
        UPDATE profiles
        SET moderation_status = 'approved', updated_at = ?
        WHERE id = ? AND moderation_status != 'removed'
      `).run(now, report.profile_id);
    }

    logAudit(
      decision === 'approved' ? 'REPORT_APPROVED' : 'REPORT_REJECTED',
      'report',
      reportId,
      moderator,
      notes
    );

    return getProfileDetail(report.profile_id, { includeUnapproved: true });
  }

  function submitDispute({ profileId, reason, details, contactHint = '' }) {
    const profile = db.prepare('SELECT * FROM profiles WHERE id = ?').get(profileId);
    if (!profile) {
      const err = new Error('Profile not found.');
      err.statusCode = 404;
      throw err;
    }

    const cleanReason = String(reason || '').trim().slice(0, 120);
    const cleanDetails = String(details || '').trim().slice(0, 2000);
    if (cleanReason.length < 3 || cleanDetails.length < 10) {
      const err = new Error('Please provide a reason and at least 10 characters of details for the takedown request.');
      err.statusCode = 400;
      throw err;
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO disputes (id, profile_id, reason, details, contact_hint, status, created_at)
      VALUES (?, ?, ?, ?, ?, 'open', ?)
    `).run(id, profileId, cleanReason, cleanDetails, String(contactHint || '').trim().slice(0, 160), now);

    logAudit('DISPUTE_SUBMITTED', 'profile', profileId, 'public', cleanReason);
    return { id, profileId, status: 'open', createdAt: now };
  }

  function listDisputes() {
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

  function resolveDispute(disputeId, decision, moderator = 'moderator', notes = '') {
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
    db.prepare(`
      UPDATE disputes
      SET status = ?, resolution_notes = ?, resolved_at = ?
      WHERE id = ?
    `).run(decision, String(notes || '').slice(0, 500), now, disputeId);

    if (decision === 'upheld_removed') {
      db.prepare("UPDATE profiles SET moderation_status = 'removed', updated_at = ? WHERE id = ?").run(
        now,
        dispute.profile_id
      );
    }

    logAudit(`DISPUTE_${decision.toUpperCase()}`, 'dispute', disputeId, moderator, notes);
    return listDisputes();
  }

  function setProfileModerationStatus(profileId, status, moderator = 'moderator', notes = '') {
    if (!['approved', 'removed'].includes(status)) {
      const err = new Error('Status must be approved or removed.');
      err.statusCode = 400;
      throw err;
    }
    const profile = db.prepare('SELECT * FROM profiles WHERE id = ?').get(profileId);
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

  function listAdminProfiles() {
    const rows = db.prepare('SELECT * FROM profiles ORDER BY updated_at DESC').all();
    return rows.map((row) => hydrateProfileSummary(row, true));
  }

  function setModerationSetting(enabled, moderator = 'moderator') {
    db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('require_moderation', ?)").run(
      enabled ? 'true' : 'false'
    );
    logAudit('SETTING_MODERATION', 'settings', 'require_moderation', moderator, String(enabled));
    return getModerationRequired();
  }

  function listAuditLogs(limit = 50) {
    return db
      .prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?')
      .all(limit);
  }

  function isUploadPubliclyAccessible(filename) {
    const photoMatch = db
      .prepare(
        `SELECT 1 FROM profile_photos ph
         JOIN reports r ON r.id = ph.report_id
         JOIN profiles p ON p.id = ph.profile_id
         WHERE ph.filename = ? AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
         LIMIT 1`
      )
      .get(filename);
    if (photoMatch) return { accessible: true, kind: 'photo' };

    const proofMatch = db
      .prepare(
        `SELECT 1 FROM report_proofs pr
         JOIN reports r ON r.id = pr.report_id
         JOIN profiles p ON p.id = pr.profile_id
         WHERE pr.filename = ? AND r.moderation_status = 'approved' AND p.moderation_status = 'approved'
         LIMIT 1`
      )
      .get(filename);
    if (proofMatch) return { accessible: true, kind: 'proof' };

    return { accessible: false, kind: null };
  }

  function getStats() {
    const allProfiles = listProfiles({ sort: 'risk' });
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
      moderationRequired: getModerationRequired(),
      categoryTotals
    };
  }

  function seedIfEmpty() {
    const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM profiles').get();
    if (countRow.cnt > 0) return;

    const seeds = [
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

        const created = createReport({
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

  return {
    db,
    uploadsDir,
    VALID_CATEGORIES,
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
    isUploadPubliclyAccessible
  };
}

module.exports = {
  createDatabase,
  VALID_CATEGORIES,
  validateIncidentDate,
  getTodayLocalYYYYMMDD
};
