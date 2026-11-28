'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createApp } = require('../server');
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
  const { server, store } = createApp({
    dbPath: env.dbPath,
    uploadsDir: env.uploadsDir,
    seed: options.seed ?? true
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store,
    cleanup: () =>
      new Promise((resolve) => {
        store.db.close();
        server.close(() => {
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

    const victor = data.profiles.find((p) => p.name === 'Victor Alvarez');
    assert.ok(victor);
    assert.equal(victor.reportCount, 1);
    assert.equal(victor.isHighlyDangerous, false);
  } finally {
    await ctx.cleanup();
  }
});

test('reporting a new abuser and adding a second report marks them as HIGHLY DANGEROUS', async () => {
  const ctx = await startTestServer({ seed: false });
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

    // First report
    const res1 = await fetch(`${ctx.baseUrl}/api/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Owen Carter',
        age: 31,
        categories: ['Assault', 'Domestic Violence'],
        statement: 'Physically shoved me and blocked the doorway during an argument.',
        proofNote: 'Urgent care report attached',
        photos: [{ dataUrl: photoDataUrl, dhash: portrait.signature.dhash, colorVec: portrait.signature.colorVec }],
        proofs: [{ dataUrl: proofDataUrl, originalName: 'intake.txt' }]
      })
    });
    assert.equal(res1.status, 201);
    const body1 = await res1.json();
    assert.equal(body1.profile.name, 'Owen Carter');
    assert.equal(body1.profile.age, 31);
    assert.equal(body1.profile.reportCount, 1);
    assert.equal(body1.profile.isHighlyDangerous, false);
    assert.equal(body1.profile.photos.length, 1);

    // Proof file should be retrievable
    const proofUrl = body1.profile.reports[0].proofs[0].url;
    const proofRes = await fetch(`${ctx.baseUrl}${proofUrl}`);
    assert.equal(proofRes.status, 200);
    assert.match(await proofRes.text(), /Hospital intake receipt #991/);

    // Match check finds Owen Carter
    const matchRes = await fetch(`${ctx.baseUrl}/api/profiles/match-check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'owen carter', age: 31 })
    });
    const matchData = await matchRes.json();
    assert.equal(matchData.matches.length, 1);
    assert.equal(matchData.matches[0].id, body1.profile.id);

    // Second woman reports Owen Carter -> must flip to HIGHLY DANGEROUS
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
    assert.equal(body2.profile.dangerStatus, 'HIGHLY DANGEROUS');
    assert.deepEqual(body2.profile.categories.sort(), ['Assault', 'Domestic Violence', 'Rape'].sort());
  } finally {
    await ctx.cleanup();
  }
});

test('search by name, category, highly dangerous filter, and picture works accurately', async () => {
  const ctx = await startTestServer({ seed: true });
  try {
    // Search by name
    const nameRes = await fetch(`${ctx.baseUrl}/api/profiles?q=mercer`);
    const nameData = await nameRes.json();
    assert.equal(nameData.profiles.length, 1);
    assert.equal(nameData.profiles[0].name, 'Daniel K. Mercer');

    // Search by category: Rape
    const catRes = await fetch(`${ctx.baseUrl}/api/profiles?category=Rape`);
    const catData = await catRes.json();
    assert.ok(catData.profiles.length >= 2);
    for (const p of catData.profiles) {
      assert.ok(p.categories.includes('Rape'));
    }

    // Filter by highly dangerous
    const dangerRes = await fetch(`${ctx.baseUrl}/api/profiles?dangerous=true`);
    const dangerData = await dangerRes.json();
    assert.ok(dangerData.profiles.length >= 2);
    for (const p of dangerData.profiles) {
      assert.equal(p.isHighlyDangerous, true);
    }

    // Search by picture using Daniel Mercer's portrait signature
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

    const imgRes = await fetch(`${ctx.baseUrl}/api/search/image`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        dhash: targetPortrait.signature.dhash,
        colorVec: targetPortrait.signature.colorVec
      })
    });
    assert.equal(imgRes.status, 200);
    const imgData = await imgRes.json();
    assert.ok(imgData.profiles.length >= 1);
    assert.equal(imgData.profiles[0].name, 'Daniel K. Mercer');
    assert.equal(imgData.profiles[0].matchScore, 100);
  } finally {
    await ctx.cleanup();
  }
});

test('validation rejects missing category, invalid age, or short statement', async () => {
  const ctx = await startTestServer({ seed: false });
  try {
    const badRes = await fetch(`${ctx.baseUrl}/api/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Test Person',
        age: 10,
        categories: [],
        statement: 'short'
      })
    });
    assert.equal(badRes.status, 400);
    const errBody = await badRes.json();
    assert.ok(errBody.error);
  } finally {
    await ctx.cleanup();
  }
});
