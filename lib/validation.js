'use strict';

const VALID_CATEGORIES = ['Assault', 'Rape', 'Domestic Violence'];

function normalizeName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

function safeJsonParse(str, fallback) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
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

function validateReportPayload(payload) {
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
  } = payload || {};

  const cleanCategories = Array.isArray(categories)
    ? [...new Set(categories.filter((c) => VALID_CATEGORIES.includes(c)))]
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

  const cleanName = String(name || '').trim().slice(0, 120);
  if (!existingProfileId && cleanName.length < 2) {
    const err = new Error("Please enter the abuser's name.");
    err.statusCode = 400;
    throw err;
  }

  return {
    existingProfileId,
    cleanName,
    cleanAliases: String(aliases || '').trim().slice(0, 160),
    numericAge: Math.round(numericAge),
    cleanGender: String(gender || '').trim().slice(0, 60),
    cleanLocation: String(locationHint || '').trim().slice(0, 120),
    cleanPhysical: String(physicalDescription || '').trim().slice(0, 1000),
    cleanCategories,
    cleanStatement,
    validIncidentDate,
    cleanProofNote: String(proofNote || '').trim().slice(0, 500),
    cleanReporterAlias:
      String(reporterAlias || '').trim().slice(0, 80) ||
      `Anonymous Survivor #${Math.floor(1000 + Math.random() * 9000)}`,
    photos: Array.isArray(photos) ? photos : [],
    proofs: Array.isArray(proofs) ? proofs : [],
    forceStatus
  };
}

function buildProfileSummary(profileRow, reports, photos, proofs) {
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
    proofCount:
      proofs.length + reports.filter((r) => r.proof_note && r.proof_note.trim().length > 0).length,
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

module.exports = {
  VALID_CATEGORIES,
  normalizeName,
  safeJsonParse,
  getTodayLocalYYYYMMDD,
  validateIncidentDate,
  validateReportPayload,
  buildProfileSummary
};
