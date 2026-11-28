'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createApp } = require('../local-server');
const { generatePortraitPNG } = require('../lib/imageHash');

function makeTempEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'beware-test-'));
  return {
    dir,
    dbPath: path.join(dir, 'test.db'),
    uploadsDir: path.join(dir, 'uploads')
  };
}

async function startTestServer(options = {}) {
  const env = makeTempEnv();
  const { server, store, ensureReady } = createApp({
    dbPath: env.dbPath,
    uploadsDir: env.uploadsDir,
    seed: options.seed ?? true,
    requireModeration: options.requireModeration ?? false
  });
  await ensureReady();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store,
    cleanup: () =>
      new Promise((resolve) => {
        server.close(async () => {
          await store.close();
          fs.rmSync(env.dir, { recursive: true, force: true });
          resolve();
        });
      })
  };
}

test('seeded registry contains profiles and marks multi-report profiles as highly dangerous', async () => {
  const ctx = await startTestServer({ seed: true });
  try {
    const res = await fetch(`${ctx.baseUrl}/api/profiles`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.profiles.length >= 4);

    const marcus = data.profiles.find((p) => p.name === 'Marcus Vance');
    assert.ok(marcus);
    assert.equal(marcus.reportCount, 3);
    assert.equal(marcus.isHighlyDangerous, true);
    assert.equal(marcus.dangerStatus, 'HIGHLY DANGEROUS');
  } finally {
    await ctx.cleanup();
  }
});

test('reporting a new abuser and adding a second report marks them as HIGHLY DANGEROUS', async () => {
  const ctx = await startTestServer({ seed: false, requireModeration: false });
  try {
    const portrait = generatePortraitPNG({
      skin: [220, 175, 145],
      hair: [30, 20, 15],
      shirt: [40, 80, 120],
      glasses: true,
      beard: true
    });
    const photoDataUrl = `data:image/png;base64,${portrait.buffer.toString('base64')}`;
    const proofDataUrl = `data:text/plain;base64,${Buffer.from('Hospital intake receipt #991').toString('base64')}`;

    const res1 = await fetch(`${ctx.baseUrl}/api/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Owen Carter',
        age: 31,
        gender: 'Male',
        categories: ['Assault', 'Domestic Violence'],
        statement: 'Physically shoved me and blocked the doorway during an argument.',
        proofNote: 'Urgent care report attached',
        photos: [{ dataUrl: photoDataUrl, dhash: portrait.signature.dhash, colorVec: portrait.signature.colorVec }],
        proofs: [{ dataUrl: proofDataUrl, originalName: 'intake.txt' }]
      })
    });
    assert.equal(res1.status, 201);
    const body1 = await res1.json();
    assert.equal(body1.profile.reportCount, 1);
    assert.equal(body1.profile.isHighlyDangerous, false);

    const proofUrl = body1.profile.reports[0].proofs[0].url;
    const proofRes = await fetch(`${ctx.baseUrl}${proofUrl}`);
    assert.equal(proofRes.status, 200);
    assert.match(await proofRes.text(), /Hospital intake receipt #991/);

    const res2 = await fetch(`${ctx.baseUrl}/api/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        existingProfileId: body1.profile.id,
        age: 31,
        categories: ['Rape'],
        statement: 'Ignored verbal refusal and prevented me from leaving his apartment.'
      })
    });
    assert.equal(res2.status, 201);
    const body2 = await res2.json();
    assert.equal(body2.profile.reportCount, 2);
    assert.equal(body2.profile.isHighlyDangerous, true);
  } finally {
    await ctx.cleanup();
  }
});
