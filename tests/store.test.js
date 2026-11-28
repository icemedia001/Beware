'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createStore } = require('../lib/store');
const { createPostgresStore } = require('../lib/postgresStore');
const { generatePortraitPNG } = require('../lib/imageHash');
const {
  detectMimeFromBuffer,
  stripJpegMetadata,
  stripPngMetadata,
  sanitizeUploadedFile
} = require('../lib/fileSecurity');

async function makeTempStore(options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'beware-store-'));
  const store = createStore({
    dbPath: path.join(dir, 'test.db'),
    uploadsDir: path.join(dir, 'uploads'),
    requireModeration: options.requireModeration ?? false
  });
  await store.init();
  if (options.seed !== false) {
    await store.seedIfEmpty();
  }
  return {
    store,
    cleanup: async () => {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
}

test('seeded store marks multi-report abusers as HIGHLY DANGEROUS', async () => {
  const { store, cleanup } = await makeTempStore({ seed: true });
  try {
    const profiles = await store.listProfiles();
    assert.ok(profiles.length >= 4);

    const marcus = profiles.find((p) => p.name === 'Marcus Vance');
    assert.ok(marcus);
    assert.equal(marcus.reportCount, 3);
    assert.equal(marcus.isHighlyDangerous, true);
    assert.equal(marcus.dangerStatus, 'HIGHLY DANGEROUS');

    const victor = profiles.find((p) => p.name === 'Victor Alvarez');
    assert.ok(victor);
    assert.equal(victor.reportCount, 1);
    assert.equal(victor.isHighlyDangerous, false);
    assert.equal(victor.dangerStatus, 'REPORTED');
  } finally {
    await cleanup();
  }
});

test('adding a second report from another woman flips person to HIGHLY DANGEROUS', async () => {
  const { store, cleanup } = await makeTempStore({ seed: false, requireModeration: false });
  try {
    const portrait = generatePortraitPNG({
      skin: [220, 175, 145],
      hair: [30, 20, 15],
      shirt: [40, 80, 120],
      glasses: true,
      beard: true
    });
    const photoDataUrl = `data:image/png;base64,${portrait.buffer.toString('base64')}`;
    const proofDataUrl = `data:text/plain;base64,${Buffer.from('Medical note #123').toString('base64')}`;

    const first = await store.createReport({
      name: 'Owen Carter',
      age: 31,
      gender: 'Male',
      physicalDescription: 'Tall, short brown hair, scar on left eyebrow',
      categories: ['Assault', 'Domestic Violence'],
      statement: 'Physically shoved me and blocked the doorway during an argument.',
      incidentDate: '2026-01-15',
      proofNote: 'Urgent care report attached',
      photos: [{ dataUrl: photoDataUrl, dhash: portrait.signature.dhash, colorVec: portrait.signature.colorVec }],
      proofs: [{ dataUrl: proofDataUrl, originalName: 'intake.txt' }]
    });

    assert.equal(first.profile.reportCount, 1);
    assert.equal(first.profile.gender, 'Male');
    assert.equal(first.profile.physicalDescription, 'Tall, short brown hair, scar on left eyebrow');
    assert.equal(first.profile.isHighlyDangerous, false);
    assert.equal(first.profile.photos.length, 1);
    assert.equal(first.profile.reports[0].proofs.length, 1);

    const byGender = await store.listProfiles({ gender: 'Male' });
    assert.equal(byGender.length, 1);
    const byDesc = await store.listProfiles({ q: 'eyebrow' });
    assert.equal(byDesc.length, 1);

    const matches = await store.findMatchingProfiles({ name: 'owen carter', age: 31 });
    assert.equal(matches.length, 1);
    assert.equal(matches[0].id, first.profile.id);

    const second = await store.createReport({
      existingProfileId: first.profile.id,
      age: 31,
      categories: ['Rape'],
      statement: 'Ignored verbal refusal and prevented me from leaving his apartment.'
    });

    assert.equal(second.profile.reportCount, 2);
    assert.equal(second.profile.isHighlyDangerous, true);
    assert.equal(second.profile.dangerStatus, 'HIGHLY DANGEROUS');
    assert.deepEqual(second.profile.categories.sort(), ['Assault', 'Domestic Violence', 'Rape'].sort());
  } finally {
    await cleanup();
  }
});

test('search by name, category, highly dangerous filter, and picture works accurately', async () => {
  const { store, cleanup } = await makeTempStore({ seed: true });
  try {
    const byName = await store.listProfiles({ q: 'mercer' });
    assert.equal(byName.length, 1);
    assert.equal(byName[0].name, 'Daniel K. Mercer');

    const byCategory = await store.listProfiles({ category: 'Rape' });
    assert.ok(byCategory.length >= 2);
    for (const p of byCategory) {
      assert.ok(p.categories.includes('Rape'));
    }

    const byDangerous = await store.listProfiles({ dangerous: true });
    assert.ok(byDangerous.length >= 2);
    for (const p of byDangerous) {
      assert.equal(p.isHighlyDangerous, true);
    }

    const targetPortrait = generatePortraitPNG({
      bgTop: [71, 85, 105],
      bgBottom: [39, 39, 42],
      skin: [228, 188, 162],
      hair: [48, 36, 28],
      shirt: [51, 65, 85],
      accent: [13, 148, 136],
      hairStyle: 1,
      glasses: true,
      beard: false
    });

    const byPicture = await store.searchByImage(targetPortrait.signature);
    assert.ok(byPicture.length >= 1);
    assert.equal(byPicture[0].name, 'Daniel K. Mercer');
    assert.equal(byPicture[0].matchScore, 100);
  } finally {
    await cleanup();
  }
});

test('validation rejects future incident dates, missing category, invalid age, and short statement', async () => {
  const { store, cleanup } = await makeTempStore({ seed: false, requireModeration: false });
  try {
    await assert.rejects(
      () =>
        store.createReport({
          name: 'Test Person',
          age: 10,
          categories: [],
          statement: 'short'
        }),
      (err) => err.statusCode === 400
    );

    const future = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await assert.rejects(
      () =>
        store.createReport({
          name: 'Future Test',
          age: 30,
          categories: ['Assault'],
          incidentDate: future,
          statement: 'Incident statement with a future date should be rejected.'
        }),
      (err) => err.statusCode === 400 && /future/i.test(err.message)
    );
  } finally {
    await cleanup();
  }
});

test('moderation queue hides pending reports until approved, and disputes can remove profiles', async () => {
  const { store, cleanup } = await makeTempStore({ seed: false, requireModeration: true });
  try {
    const queued = await store.createReport({
      name: 'Queued Suspect',
      age: 35,
      gender: 'Male',
      categories: ['Assault'],
      statement: 'Submitted when pre-publication moderation queue is active.'
    });

    assert.equal(queued.moderationStatus, 'pending');
    assert.equal(queued.profile, null);
    assert.equal((await store.listProfiles()).length, 0);

    const pending = await store.listPendingReports();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].profileName, 'Queued Suspect');

    await store.moderateReport(queued.reportId, 'approved', 'mod-1', 'Verified report');
    const published = await store.listProfiles();
    assert.equal(published.length, 1);
    assert.equal(published[0].name, 'Queued Suspect');

    const dispute = await store.submitDispute({
      profileId: published[0].id,
      reason: 'Mistaken identity / Wrong photo',
      details: 'Disputing this profile because it uses the wrong individual.'
    });
    assert.equal((await store.listDisputes()).length, 1);

    await store.resolveDispute(dispute.id, 'upheld_removed', 'mod-1', 'Removed after review');
    assert.equal((await store.listProfiles()).length, 0);
    assert.ok((await store.listAuditLogs()).length >= 4);
  } finally {
    await cleanup();
  }
});

test('DB-backed admin sessions and rate limits work across requests', async () => {
  const { store, cleanup } = await makeTempStore({ seed: false });
  try {
    const token = await store.createAdminSession(60000);
    assert.equal(await store.verifyAdminSession(token), true);
    assert.equal(await store.verifyAdminSession('invalid-token'), false);

    assert.equal((await store.checkRateLimit('ip:1', 2, 60000)).allowed, true);
    assert.equal((await store.checkRateLimit('ip:1', 2, 60000)).allowed, true);
    assert.equal((await store.checkRateLimit('ip:1', 2, 60000)).allowed, false);
  } finally {
    await cleanup();
  }
});

test('postgresStore executes transactional writes and queries with mock Pool', async () => {
  const executed = [];
  const mockPool = {
    async query(sql, params = []) {
      executed.push({ sql: sql.trim(), params });
      if (sql.includes("SELECT value FROM settings")) {
        return { rows: [{ value: 'false' }] };
      }
      if (sql.includes('INSERT INTO rate_limits')) {
        return { rows: [{ count: 1, reset_at: Date.now() + 60000 }] };
      }
      if (sql.includes('SELECT * FROM profiles WHERE id =')) {
        return {
          rows: [
            {
              id: 'p1',
              name: 'Mock Person',
              normalized_name: 'mock person',
              aliases: '',
              age: 30,
              gender: 'Male',
              location_hint: '',
              physical_description: '',
              moderation_status: 'approved',
              created_at: '2026-01-01T00:00:00.000Z',
              updated_at: '2026-01-01T00:00:00.000Z'
            }
          ]
        };
      }
      if (sql.includes('FROM reports WHERE profile_id =')) {
        return {
          rows: [
            {
              id: 'r1',
              profile_id: 'p1',
              reporter_code: 'rep_1',
              reporter_alias: 'Anon',
              reported_age: 30,
              categories_json: '["Assault"]',
              statement: 'Mock statement text',
              incident_date: '2026-01-01',
              location_hint: '',
              proof_note: '',
              moderation_status: 'approved',
              created_at: '2026-01-01T00:00:00.000Z'
            }
          ]
        };
      }
      return { rows: [] };
    },
    async connect() {
      return {
        query: (sql, params) => mockPool.query(sql, params),
        release: () => {}
      };
    },
    async end() {}
  };

  const pgStore = createPostgresStore({ pool: mockPool, requireModeration: false });
  const res = await pgStore.createReport({
    name: 'Mock Person',
    age: 30,
    gender: 'Male',
    categories: ['Assault'],
    statement: 'Mock statement verifying transaction flow.'
  });

  assert.equal(res.moderationStatus, 'approved');
  assert.ok(executed.some((e) => e.sql === 'BEGIN'));
  assert.ok(executed.some((e) => e.sql === 'COMMIT'));
  assert.equal((await pgStore.checkRateLimit('pg:1', 5, 60000)).allowed, true);
  await pgStore.close();
});

test('file security validates magic bytes and strips JPEG/PNG metadata', () => {
  const fakeImg = `data:image/png;base64,${Buffer.from('<html><script>alert(1)</script></html>').toString('base64')}`;
  assert.throws(
    () => sanitizeUploadedFile(fakeImg, 'photo'),
    (err) => err.statusCode === 400
  );

  const fakeExifPayload = Buffer.from('Exif\0\0GPS_LAT_SECRET');
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(fakeExifPayload.length + 2, 0);
  const fakeJpeg = Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    Buffer.from([0xff, 0xe1]),
    app1Len,
    fakeExifPayload,
    Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x02, 0xff, 0xd9])
  ]);
  assert.equal(detectMimeFromBuffer(fakeJpeg), 'image/jpeg');
  const strippedJpeg = stripJpegMetadata(fakeJpeg);
  assert.equal(strippedJpeg.includes(Buffer.from('GPS_LAT_SECRET')), false);

  const portrait = generatePortraitPNG({});
  const textPayload = Buffer.from('Author\0SecretLocation');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(textPayload.length, 0);
  const textChunk = Buffer.concat([lenBuf, Buffer.from('tEXt'), textPayload, Buffer.alloc(4)]);
  const pngWithMeta = Buffer.concat([
    portrait.buffer.subarray(0, portrait.buffer.length - 12),
    textChunk,
    portrait.buffer.subarray(portrait.buffer.length - 12)
  ]);
  const strippedPng = stripPngMetadata(pngWithMeta);
  assert.equal(strippedPng.includes(Buffer.from('SecretLocation')), false);
});
