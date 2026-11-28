'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createDatabase } = require('../lib/db');
const { generatePortraitPNG } = require('../lib/imageHash');
const {
  detectMimeFromBuffer,
  stripJpegMetadata,
  stripPngMetadata,
  sanitizeUploadedFile,
  createRateLimiter
} = require('../lib/fileSecurity');

function makeTempStore(options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'beware-store-'));
  const store = createDatabase({
    dbPath: path.join(dir, 'test.db'),
    uploadsDir: path.join(dir, 'uploads'),
    requireModeration: options.requireModeration ?? false
  });
  if (options.seed !== false) store.seedIfEmpty();
  return {
    store,
    cleanup: () => {
      store.db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
}

test('seeded store marks multi-report abusers as HIGHLY DANGEROUS', () => {
  const { store, cleanup } = makeTempStore({ seed: true });
  try {
    const profiles = store.listProfiles();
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
    cleanup();
  }
});

test('adding a second report from another woman flips person to HIGHLY DANGEROUS', () => {
  const { store, cleanup } = makeTempStore({ seed: false, requireModeration: false });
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

    const first = store.createReport({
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

    const byGender = store.listProfiles({ gender: 'Male' });
    assert.equal(byGender.length, 1);
    const byDesc = store.listProfiles({ q: 'eyebrow' });
    assert.equal(byDesc.length, 1);

    const matches = store.findMatchingProfiles({ name: 'owen carter', age: 31 });
    assert.equal(matches.length, 1);
    assert.equal(matches[0].id, first.profile.id);

    const second = store.createReport({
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
    cleanup();
  }
});

test('search by name, category, highly dangerous filter, and picture works accurately', () => {
  const { store, cleanup } = makeTempStore({ seed: true });
  try {
    const byName = store.listProfiles({ q: 'mercer' });
    assert.equal(byName.length, 1);
    assert.equal(byName[0].name, 'Daniel K. Mercer');

    const byCategory = store.listProfiles({ category: 'Rape' });
    assert.ok(byCategory.length >= 2);
    for (const p of byCategory) {
      assert.ok(p.categories.includes('Rape'));
    }

    const byDangerous = store.listProfiles({ dangerous: true });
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

    const byPicture = store.searchByImage(targetPortrait.signature);
    assert.ok(byPicture.length >= 1);
    assert.equal(byPicture[0].name, 'Daniel K. Mercer');
    assert.equal(byPicture[0].matchScore, 100);
  } finally {
    cleanup();
  }
});

test('validation rejects future incident dates, missing category, invalid age, and short statement', () => {
  const { store, cleanup } = makeTempStore({ seed: false, requireModeration: false });
  try {
    assert.throws(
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
    assert.throws(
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
    cleanup();
  }
});

test('moderation queue hides pending reports until approved, and disputes can remove profiles', () => {
  const { store, cleanup } = makeTempStore({ seed: false, requireModeration: true });
  try {
    const queued = store.createReport({
      name: 'Queued Suspect',
      age: 35,
      gender: 'Male',
      categories: ['Assault'],
      statement: 'Submitted when pre-publication moderation queue is active.'
    });

    assert.equal(queued.moderationStatus, 'pending');
    assert.equal(queued.profile, null);
    assert.equal(store.listProfiles().length, 0);

    const pending = store.listPendingReports();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].profileName, 'Queued Suspect');

    store.moderateReport(queued.reportId, 'approved', 'mod-1', 'Verified report');
    const published = store.listProfiles();
    assert.equal(published.length, 1);
    assert.equal(published[0].name, 'Queued Suspect');

    const dispute = store.submitDispute({
      profileId: published[0].id,
      reason: 'Mistaken identity / Wrong photo',
      details: 'Disputing this profile because it uses the wrong individual.'
    });
    assert.equal(store.listDisputes().length, 1);

    store.resolveDispute(dispute.id, 'upheld_removed', 'mod-1', 'Removed after review');
    assert.equal(store.listProfiles().length, 0);
    assert.ok(store.listAuditLogs().length >= 4);
  } finally {
    cleanup();
  }
});

test('file security validates magic bytes, strips JPEG/PNG metadata, and enforces rate limits', () => {
  // 1. Magic byte rejection for disguised binary/HTML
  const fakeImg = `data:image/png;base64,${Buffer.from('<html><script>alert(1)</script></html>').toString('base64')}`;
  assert.throws(
    () => sanitizeUploadedFile(fakeImg, 'photo'),
    (err) => err.statusCode === 400
  );

  // 2. JPEG APP1 (EXIF) + COM stripping
  const fakeExifPayload = Buffer.from('Exif\0\0GPS_LAT_SECRET');
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(fakeExifPayload.length + 2, 0);
  const fakeJpeg = Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    Buffer.from([0xff, 0xe1]), // APP1 (EXIF)
    app1Len,
    fakeExifPayload,
    Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x02, 0xff, 0xd9]) // SOS + EOI
  ]);
  assert.equal(detectMimeFromBuffer(fakeJpeg), 'image/jpeg');
  const strippedJpeg = stripJpegMetadata(fakeJpeg);
  assert.equal(strippedJpeg.includes(Buffer.from('GPS_LAT_SECRET')), false);

  // 3. PNG tEXt/eXIf chunk stripping
  const portrait = generatePortraitPNG({});
  const textPayload = Buffer.from('Author\0SecretLocation');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(textPayload.length, 0);
  const textChunk = Buffer.concat([lenBuf, Buffer.from('tEXt'), textPayload, Buffer.alloc(4)]);
  // Insert before IEND (last 12 bytes)
  const pngWithMeta = Buffer.concat([
    portrait.buffer.subarray(0, portrait.buffer.length - 12),
    textChunk,
    portrait.buffer.subarray(portrait.buffer.length - 12)
  ]);
  const strippedPng = stripPngMetadata(pngWithMeta);
  assert.equal(strippedPng.includes(Buffer.from('SecretLocation')), false);

  // 4. Rate limiter
  const rl = createRateLimiter();
  assert.equal(rl.check('ip:1', 2, 60000).allowed, true);
  assert.equal(rl.check('ip:1', 2, 60000).allowed, true);
  assert.equal(rl.check('ip:1', 2, 60000).allowed, false);
});
