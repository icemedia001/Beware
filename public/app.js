'use strict';

// --- Client-side Perceptual Image Hashing (matches lib/imageHash.js exactly) ---

function computeSignatureFromRGBA(rgba, width, height) {
  const cols = 17;
  const rows = 16;
  const gray = new Float64Array(cols * rows);

  for (let y = 0; y < rows; y++) {
    const sy = Math.min(height - 1, Math.floor(((y + 0.5) / rows) * height));
    for (let x = 0; x < cols; x++) {
      const sx = Math.min(width - 1, Math.floor(((x + 0.5) / cols) * width));
      const idx = (sy * width + sx) * 4;
      gray[y * cols + x] = 0.299 * rgba[idx] + 0.587 * rgba[idx + 1] + 0.114 * rgba[idx + 2];
    }
  }

  let hex = '';
  let nibble = 0;
  let bitCount = 0;
  for (let y = 0; y < rows; y++) {
    for (let x = 0; x < 16; x++) {
      const bit = gray[y * cols + x] < gray[y * cols + x + 1] ? 1 : 0;
      nibble = (nibble << 1) | bit;
      bitCount++;
      if (bitCount === 4) {
        hex += nibble.toString(16);
        nibble = 0;
        bitCount = 0;
      }
    }
  }

  const gridSize = 4;
  const colorVec = [];
  for (let gy = 0; gy < gridSize; gy++) {
    const yStart = Math.floor((gy / gridSize) * height);
    const yEnd = Math.max(yStart + 1, Math.floor(((gy + 1) / gridSize) * height));
    for (let gx = 0; gx < gridSize; gx++) {
      const xStart = Math.floor((gx / gridSize) * width);
      const xEnd = Math.max(xStart + 1, Math.floor(((gx + 1) / gridSize) * width));
      let rSum = 0;
      let gSum = 0;
      let bSum = 0;
      let count = 0;
      const stepY = Math.max(1, Math.floor((yEnd - yStart) / 8));
      const stepX = Math.max(1, Math.floor((xEnd - xStart) / 8));
      for (let py = yStart; py < yEnd; py += stepY) {
        for (let px = xStart; px < xEnd; px += stepX) {
          const idx = (py * width + px) * 4;
          rSum += rgba[idx];
          gSum += rgba[idx + 1];
          bSum += rgba[idx + 2];
          count++;
        }
      }
      const denom = count * 255 || 1;
      colorVec.push(
        Number((rSum / denom).toFixed(4)),
        Number((gSum / denom).toFixed(4)),
        Number((bSum / denom).toFixed(4))
      );
    }
  }

  return { dhash: hex, colorVec };
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('Could not read file'));
    reader.readAsDataURL(file);
  });
}

async function processImageFile(file, maxDim = 900) {
  const dataUrl = await readFileAsDataUrl(file);
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      // Compute perceptual signature on exact rendered dimensions (capped for speed)
      const sigWidth = Math.min(240, img.naturalWidth || 240);
      const sigHeight = Math.min(240, img.naturalHeight || 240);
      const sigCanvas = document.createElement('canvas');
      sigCanvas.width = sigWidth;
      sigCanvas.height = sigHeight;
      const sigCtx = sigCanvas.getContext('2d');
      sigCtx.drawImage(img, 0, 0, sigWidth, sigHeight);
      const rgba = sigCtx.getImageData(0, 0, sigWidth, sigHeight).data;
      const signature = computeSignatureFromRGBA(rgba, sigWidth, sigHeight);

      // Resize stored upload if very large
      let outW = img.naturalWidth || sigWidth;
      let outH = img.naturalHeight || sigHeight;
      if (outW > maxDim || outH > maxDim) {
        const scale = maxDim / Math.max(outW, outH);
        outW = Math.round(outW * scale);
        outH = Math.round(outH * scale);
        const outCanvas = document.createElement('canvas');
        outCanvas.width = outW;
        outCanvas.height = outH;
        outCanvas.getContext('2d').drawImage(img, 0, 0, outW, outH);
        resolve({
          dataUrl: outCanvas.toDataURL('image/jpeg', 0.88),
          dhash: signature.dhash,
          colorVec: signature.colorVec,
          name: file.name
        });
        return;
      }

      resolve({
        dataUrl,
        dhash: signature.dhash,
        colorVec: signature.colorVec,
        name: file.name
      });
    };
    img.onerror = () => reject(new Error('Invalid image file'));
    img.src = dataUrl;
  });
}

// --- Application State ---

function getTodayLocalYYYYMMDD() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

const repDateInput = document.getElementById('repDate');
if (repDateInput) {
  repDateInput.max = getTodayLocalYYYYMMDD();
}

const state = {
  q: '',
  category: 'ALL',
  gender: 'ALL',
  dangerousOnly: false,
  sort: 'risk',
  pictureSignature: null,
  picturePreviewUrl: null,
  profiles: [],
  stats: null,
  pendingPhotos: [],
  pendingProofs: [],
  linkedProfile: null,
  adminToken: '',
  activeModTab: 'pending',
  adminDashboard: null,
  disputeTargetProfile: null
};

// --- DOM Elements ---

const profilesGrid = document.getElementById('profilesGrid');
const resultsSummary = document.getElementById('resultsSummary');
const resetFiltersBtn = document.getElementById('resetFiltersBtn');
const searchNameInput = document.getElementById('searchNameInput');
const genderFilterSelect = document.getElementById('genderFilterSelect');
const sortSelect = document.getElementById('sortSelect');
const dangerousOnlyBtn = document.getElementById('dangerousOnlyBtn');
const togglePictureSearchBtn = document.getElementById('togglePictureSearchBtn');
const pictureSearchDrawer = document.getElementById('pictureSearchDrawer');
const pictureSearchDropzone = document.getElementById('pictureSearchDropzone');
const pictureSearchInput = document.getElementById('pictureSearchInput');
const pictureDropzoneEmpty = document.getElementById('pictureDropzoneEmpty');
const pictureDropzonePreview = document.getElementById('pictureDropzonePreview');
const pictureSearchPreviewImg = document.getElementById('pictureSearchPreviewImg');
const pictureSearchStatus = document.getElementById('pictureSearchStatus');
const pictureSearchSub = document.getElementById('pictureSearchSub');
const changeSearchPicBtn = document.getElementById('changeSearchPicBtn');
const clearPictureSearchBtn = document.getElementById('clearPictureSearchBtn');

const reportDialog = document.getElementById('reportDialog');
const detailDialog = document.getElementById('detailDialog');
const resourcesDialog = document.getElementById('resourcesDialog');
const reportForm = document.getElementById('reportForm');
const formErrorBanner = document.getElementById('formErrorBanner');
const linkedProfileBanner = document.getElementById('linkedProfileBanner');
const linkedProfileLabel = document.getElementById('linkedProfileLabel');
const matchSuggestionsBox = document.getElementById('matchSuggestionsBox');
const matchSuggestionsList = document.getElementById('matchSuggestionsList');
const toastBanner = document.getElementById('toastBanner');

// --- Quick Exit Safety Feature ---

function triggerQuickExit() {
  window.location.replace('https://www.wikipedia.org');
}

document.getElementById('quickExitBtn').addEventListener('click', triggerQuickExit);

let lastEscTime = 0;
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const now = Date.now();
    if (now - lastEscTime < 650) {
      triggerQuickExit();
    }
    lastEscTime = now;
  }
});

// Discreet blur toggle button
const discreetBlurBtn = document.getElementById('discreetBlurToggle');
const discreetBlurLabel = document.getElementById('discreetBlurLabel');

function setDiscreetBlur(enabled) {
  document.body.classList.toggle('discreet-blur', enabled);
  discreetBlurBtn.setAttribute('aria-pressed', String(enabled));
  discreetBlurLabel.textContent = enabled ? 'Discreet Blur: ON' : 'Discreet Blur: OFF';
  try {
    localStorage.setItem('beware_discreet_blur', enabled ? '1' : '0');
  } catch {
    // ignore storage errors
  }
}

try {
  if (localStorage.getItem('beware_discreet_blur') === '1') {
    setDiscreetBlur(true);
  }
} catch {
  // ignore storage errors
}

discreetBlurBtn.addEventListener('click', () => {
  const isActive = document.body.classList.contains('discreet-blur');
  setDiscreetBlur(!isActive);
});

// --- Helpers ---

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function catClass(cat) {
  return `cat-${cat.replace(/\s+/g, '-')}`;
}

function formatDate(iso) {
  if (!iso) return 'Date not specified';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

let toastTimer = null;
function showToast(msg) {
  toastBanner.textContent = msg;
  toastBanner.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastBanner.hidden = true;
  }, 4500);
}

// --- Data Fetching & Rendering ---

async function loadProfiles() {
  try {
    let data;
    if (state.pictureSignature) {
      const res = await fetch('/api/search/image', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dhash: state.pictureSignature.dhash,
          colorVec: state.pictureSignature.colorVec,
          q: state.q,
          category: state.category,
          gender: state.gender,
          dangerous: state.dangerousOnly
        })
      });
      data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Picture search failed.');
      const statsRes = await fetch('/api/stats');
      data.stats = statsRes.ok ? await statsRes.json() : null;
    } else {
      const params = new URLSearchParams();
      if (state.q.trim()) params.set('q', state.q.trim());
      if (state.category !== 'ALL') params.set('category', state.category);
      if (state.gender !== 'ALL') params.set('gender', state.gender);
      if (state.dangerousOnly) params.set('dangerous', 'true');
      params.set('sort', state.sort);

      const res = await fetch(`/api/profiles?${params.toString()}`);
      data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to load reports.');
    }

    state.profiles = data.profiles || [];
    if (data.stats) {
      state.stats = data.stats;
      renderStats(data.stats);
    }
    renderProfiles();
  } catch (err) {
    resultsSummary.textContent = 'Service setup required';
    profilesGrid.innerHTML = `<div class="empty-state">${escapeHtml(err.message || 'Unable to load reports right now. Please try refreshing.')}</div>`;
  }
}

function renderStats(stats) {
  document.getElementById('statDangerousCount').textContent = stats.highlyDangerousCount;
  document.getElementById('statProfilesCount').textContent = stats.totalProfiles;
  document.getElementById('statReportsCount').textContent = stats.totalReports;
  const badge = document.getElementById('pendingBadge');
  if (badge) {
    const pending = stats.pendingReportsCount || 0;
    badge.textContent = pending;
    badge.hidden = pending === 0;
  }
}

function renderProfiles() {
  const hasActiveFilters = Boolean(
    state.q.trim() || state.category !== 'ALL' || state.gender !== 'ALL' || state.dangerousOnly || state.pictureSignature
  );
  resetFiltersBtn.hidden = !hasActiveFilters;

  if (state.pictureSignature) {
    resultsSummary.textContent = `Picture search: ${state.profiles.length} visual match${state.profiles.length === 1 ? '' : 'es'} found`;
  } else {
    resultsSummary.textContent = `Showing ${state.profiles.length} reported individual${state.profiles.length === 1 ? '' : 's'}`;
  }

  if (state.profiles.length === 0) {
    profilesGrid.innerHTML = `
      <div class="empty-state">
        <h3>No matching reports found</h3>
        <p>${state.pictureSignature
          ? 'No photos in the registry matched strongly enough. Try a clearer front-facing picture or search by name and category.'
          : 'Try clearing your search filters, or file a new report to warn the community.'}</p>
      </div>
    `;
    return;
  }

  profilesGrid.innerHTML = state.profiles
    .map((p) => {
      const primaryPhoto = p.photos && p.photos.length > 0 ? p.photos[0].url : null;
      const dangerBanner = p.isHighlyDangerous
        ? `<div class="danger-ribbon">
             <span>HIGHLY DANGEROUS</span>
             <span>${p.reportCount} Reports</span>
           </div>`
        : '';

      const catBadges = p.categories
        .map((c) => `<span class="cat-badge ${catClass(c)}">${escapeHtml(c)}</span>`)
        .join('');

      const proofBadge = p.proofCount > 0
        ? `<span class="proof-badge">${p.proofCount} Proof Item${p.proofCount === 1 ? '' : 's'}</span>`
        : '';

      const matchBadge = typeof p.matchScore === 'number'
        ? `<span class="match-badge">${p.matchScore}% Visual Match</span>`
        : '';

      return `
        <article class="profile-card ${p.isHighlyDangerous ? 'is-dangerous' : ''}">
          ${dangerBanner}
          <div class="card-media">
            ${primaryPhoto
              ? `<img src="${escapeHtml(primaryPhoto)}" alt="Reported photo of ${escapeHtml(p.name)}" loading="lazy">`
              : `<div class="no-photo-placeholder">
                   <strong>No Photo Provided</strong>
                   <p class="no-photo-desc">${escapeHtml(p.physicalDescription || 'No physical description added yet.')}</p>
                 </div>`}
            ${matchBadge}
            <span class="report-count-pill">${p.reportCount} Report${p.reportCount === 1 ? '' : 's'}</span>
          </div>
          <div class="card-body">
            <div class="card-title-row">
              <h3>${escapeHtml(p.name)}</h3>
              <span class="age-pill">${p.gender ? `${escapeHtml(p.gender)} &bull; ` : ''}Age ${p.age}</span>
            </div>
            <p class="card-submeta">
              ${[p.aliases ? `Also known as: ${p.aliases}` : '', p.locationHint].filter(Boolean).map(escapeHtml).join(' &bull; ') || 'Location not specified'}
            </p>
            <div class="badge-row">
              ${catBadges}
              ${proofBadge}
            </div>
            <p class="card-excerpt">${escapeHtml(p.latestStatement)}</p>
            <div class="card-actions">
              <button type="button" class="btn btn-secondary" data-view-profile="${escapeHtml(p.id)}">View Details</button>
              <button type="button" class="btn btn-danger" data-report-against="${escapeHtml(p.id)}" data-report-name="${escapeHtml(p.name)}" data-report-age="${p.age}" data-report-gender="${escapeHtml(p.gender || '')}">+ Report</button>
            </div>
          </div>
        </article>
      `;
    })
    .join('');
}

// --- Search & Filter Controls ---

let searchDebounce = null;
searchNameInput.addEventListener('input', () => {
  state.q = searchNameInput.value;
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(loadProfiles, 180);
});

sortSelect.addEventListener('change', () => {
  state.sort = sortSelect.value;
  loadProfiles();
});

genderFilterSelect.addEventListener('change', () => {
  state.gender = genderFilterSelect.value;
  loadProfiles();
});

document.querySelectorAll('.chip[data-category]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.chip[data-category]').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.category = btn.dataset.category;
    loadProfiles();
  });
});

dangerousOnlyBtn.addEventListener('click', () => {
  state.dangerousOnly = !state.dangerousOnly;
  dangerousOnlyBtn.setAttribute('aria-pressed', String(state.dangerousOnly));
  loadProfiles();
});

document.getElementById('statDangerousBtn').addEventListener('click', () => {
  state.dangerousOnly = true;
  dangerousOnlyBtn.setAttribute('aria-pressed', 'true');
  loadProfiles();
});

document.getElementById('statProfilesBtn').addEventListener('click', () => {
  resetAllFilters();
});

function resetAllFilters() {
  state.q = '';
  state.category = 'ALL';
  state.gender = 'ALL';
  state.dangerousOnly = false;
  state.pictureSignature = null;
  state.picturePreviewUrl = null;
  searchNameInput.value = '';
  genderFilterSelect.value = 'ALL';
  dangerousOnlyBtn.setAttribute('aria-pressed', 'false');
  document.querySelectorAll('.chip[data-category]').forEach((b) => {
    b.classList.toggle('active', b.dataset.category === 'ALL');
  });
  pictureDropzonePreview.hidden = true;
  pictureDropzoneEmpty.hidden = false;
  pictureSearchInput.value = '';
  loadProfiles();
}

resetFiltersBtn.addEventListener('click', resetAllFilters);

// --- Picture Search Handlers ---

togglePictureSearchBtn.addEventListener('click', () => {
  const isOpen = !pictureSearchDrawer.hidden;
  pictureSearchDrawer.hidden = isOpen;
  togglePictureSearchBtn.setAttribute('aria-expanded', String(!isOpen));
});

pictureSearchDropzone.addEventListener('click', (e) => {
  if (e.target.closest('button')) return;
  pictureSearchInput.click();
});

pictureSearchDropzone.addEventListener('keydown', (e) => {
  if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('button')) {
    e.preventDefault();
    pictureSearchInput.click();
  }
});

pictureSearchDropzone.addEventListener('dragover', (e) => {
  e.preventDefault();
  pictureSearchDropzone.classList.add('drag-over');
});

pictureSearchDropzone.addEventListener('dragleave', () => {
  pictureSearchDropzone.classList.remove('drag-over');
});

pictureSearchDropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  pictureSearchDropzone.classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file && file.type.startsWith('image/')) {
    handlePictureSearchFile(file);
  }
});

pictureSearchInput.addEventListener('change', () => {
  const file = pictureSearchInput.files[0];
  if (file) handlePictureSearchFile(file);
});

changeSearchPicBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  pictureSearchInput.click();
});

clearPictureSearchBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  state.pictureSignature = null;
  state.picturePreviewUrl = null;
  pictureDropzonePreview.hidden = true;
  pictureDropzoneEmpty.hidden = false;
  pictureSearchInput.value = '';
  loadProfiles();
});

async function handlePictureSearchFile(file) {
  pictureDropzoneEmpty.hidden = true;
  pictureDropzonePreview.hidden = false;
  pictureSearchStatus.textContent = 'Analyzing picture...';
  pictureSearchSub.textContent = file.name;

  try {
    const processed = await processImageFile(file);
    state.pictureSignature = { dhash: processed.dhash, colorVec: processed.colorVec };
    state.picturePreviewUrl = processed.dataUrl;
    pictureSearchPreviewImg.src = processed.dataUrl;
    pictureSearchStatus.textContent = 'Visual Search Active';
    pictureSearchSub.textContent = `Showing visual matches for ${file.name}`;
    await loadProfiles();
  } catch (err) {
    pictureSearchStatus.textContent = 'Could not read image';
    pictureSearchSub.textContent = err.message;
  }
}

// --- Modal Controls ---

document.querySelectorAll('[data-close-dialog]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const dialog = document.getElementById(btn.dataset.closeDialog);
    if (dialog) dialog.close();
  });
});

document.getElementById('openResourcesBtn').addEventListener('click', () => {
  resourcesDialog.showModal();
});

document.getElementById('openReportBtn').addEventListener('click', () => {
  openReportModal(null);
});

// Delegated clicks for cards
profilesGrid.addEventListener('click', (e) => {
  const viewBtn = e.target.closest('[data-view-profile]');
  if (viewBtn) {
    openProfileDetail(viewBtn.dataset.viewProfile);
    return;
  }
  const repBtn = e.target.closest('[data-report-against]');
  if (repBtn) {
    openReportModal({
      id: repBtn.dataset.reportAgainst,
      name: repBtn.dataset.reportName,
      age: Number(repBtn.dataset.reportAge),
      gender: repBtn.dataset.reportGender || ''
    });
  }
});

// --- Profile Detail Modal ---

async function openProfileDetail(profileId) {
  try {
    const res = await fetch(`/api/profiles/${encodeURIComponent(profileId)}`);
    if (!res.ok) return;
    const { profile } = await res.json();

    document.getElementById('detailNameTitle').textContent = profile.name;
    document.getElementById('detailMetaLine').textContent = [
      profile.gender || '',
      `Age ${profile.age}`,
      profile.aliases ? `Aliases: ${profile.aliases}` : '',
      profile.locationHint ? `Area: ${profile.locationHint}` : '',
      `${profile.reportCount} Independent Report${profile.reportCount === 1 ? '' : 's'}`
    ]
      .filter(Boolean)
      .join(' • ');

    const dangerHeader = document.getElementById('detailDangerHeader');
    dangerHeader.innerHTML = profile.isHighlyDangerous
      ? `<span class="inline-danger-pill">HIGHLY DANGEROUS &bull; ${profile.reportCount} REPORTS</span>`
      : '';

    const body = document.getElementById('detailBody');
    const firstPhoto = profile.photos[0]?.url || '';
    const catBadges = profile.categories
      .map((c) => `<span class="cat-badge ${catClass(c)}">${escapeHtml(c)}</span>`)
      .join('');

    body.innerHTML = `
      ${profile.isHighlyDangerous ? `
        <div class="detail-danger-alert" role="alert">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/>
            <line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          <div>
            <strong>HIGHLY DANGEROUS WARNING:</strong> This individual has been reported by <strong>${profile.reportCount} women</strong>. Exercise extreme caution.
          </div>
        </div>
      ` : ''}

      <div class="detail-top-grid">
        <div class="gallery-box">
          ${firstPhoto
            ? `<img src="${escapeHtml(firstPhoto)}" alt="Photo of ${escapeHtml(profile.name)}" class="gallery-main-img" id="detailMainImg">`
            : `<div class="gallery-main-img no-photo-placeholder">
                 <strong>No Photo Provided</strong>
                 <p class="no-photo-desc">${escapeHtml(profile.physicalDescription || 'No physical description provided.')}</p>
               </div>`}
          ${profile.photos.length > 1 ? `
            <div class="gallery-thumbs">
              ${profile.photos.map((ph, idx) => `
                <img src="${escapeHtml(ph.url)}" alt="Photo ${idx + 1}" class="${idx === 0 ? 'active' : ''}" data-gallery-thumb="${escapeHtml(ph.url)}">
              `).join('')}
            </div>
          ` : ''}
        </div>

        <div class="detail-info-list">
          <div class="badge-row">${catBadges}</div>
          <div class="info-kv"><strong>Name:</strong> ${escapeHtml(profile.name)}</div>
          <div class="info-kv"><strong>Reported Age:</strong> ${profile.age}</div>
          ${profile.gender ? `<div class="info-kv"><strong>Gender:</strong> ${escapeHtml(profile.gender)}</div>` : ''}
          ${profile.aliases ? `<div class="info-kv"><strong>Known Aliases:</strong> ${escapeHtml(profile.aliases)}</div>` : ''}
          ${profile.locationHint ? `<div class="info-kv"><strong>Area / City:</strong> ${escapeHtml(profile.locationHint)}</div>` : ''}
          ${profile.physicalDescription ? `<div class="info-kv"><strong>Physical Description:</strong> ${escapeHtml(profile.physicalDescription)}</div>` : ''}
          <div class="info-kv"><strong>Total Reports Filed:</strong> ${profile.reportCount}</div>
          <div class="info-kv"><strong>Supporting Proof Items:</strong> ${profile.proofCount}</div>
        </div>
      </div>

      <div>
        <h3>Submitted Survivor Reports (${profile.reports.length})</h3>
        <div class="reports-timeline">
          ${profile.reports.map((rep, idx) => `
            <div class="report-entry">
              <div class="report-entry-head">
                <strong>Report #${profile.reports.length - idx} &bull; ${escapeHtml(rep.reporterAlias)}</strong>
                <span>Submitted ${formatDate(rep.createdAt)}${rep.incidentDate ? ` &bull; Incident: ${escapeHtml(rep.incidentDate)}` : ''}</span>
              </div>
              <div class="badge-row">
                ${rep.categories.map((c) => `<span class="cat-badge ${catClass(c)}">${escapeHtml(c)}</span>`).join('')}
                <span class="age-pill">Age at report: ${rep.reportedAge}</span>
              </div>
              <p style="margin:0; font-size:0.92rem;">${escapeHtml(rep.statement)}</p>
              ${(rep.proofNote || rep.proofs.length > 0) ? `
                <div class="proof-section">
                  <strong style="font-size:0.82rem;">Proof / Supporting Evidence:</strong>
                  ${rep.proofNote ? `<p style="margin:0; font-size:0.84rem; color:var(--ink-muted);">${escapeHtml(rep.proofNote)}</p>` : ''}
                  ${rep.proofs.length > 0 ? `
                    <div class="proof-items">
                      ${rep.proofs.map((pr) => {
                        if (pr.mimeType && pr.mimeType.startsWith('image/')) {
                          return `
                            <div class="proof-img-wrap">
                              <img src="${escapeHtml(pr.url)}" alt="${escapeHtml(pr.originalName)}" class="proof-img-blurred">
                              <button type="button" class="btn btn-sm btn-secondary" data-reveal-proof>Reveal Evidence Image</button>
                            </div>
                          `;
                        }
                        return `<a class="btn btn-sm btn-secondary" href="${escapeHtml(pr.url)}" target="_blank" rel="noopener">${escapeHtml(pr.originalName)}</a>`;
                      }).join('')}
                    </div>
                  ` : ''}
                </div>
              ` : ''}
            </div>
          `).join('')}
        </div>
      </div>
    `;

    // Wire gallery thumbnails
    body.querySelectorAll('[data-gallery-thumb]').forEach((img) => {
      img.addEventListener('click', () => {
        const mainImg = document.getElementById('detailMainImg');
        if (mainImg) mainImg.src = img.dataset.galleryThumb;
        body.querySelectorAll('[data-gallery-thumb]').forEach((t) => t.classList.remove('active'));
        img.classList.add('active');
      });
    });

    // Wire proof reveal toggles
    body.querySelectorAll('[data-reveal-proof]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const img = btn.previousElementSibling;
        const revealed = img.classList.toggle('revealed');
        btn.textContent = revealed ? 'Hide Evidence Image' : 'Reveal Evidence Image';
      });
    });

    const addBtn = document.getElementById('detailAddReportBtn');
    addBtn.onclick = () => {
      detailDialog.close();
      openReportModal({
        id: profile.id,
        name: profile.name,
        age: profile.age,
        gender: profile.gender || ''
      });
    };

    const disputeBtn = document.getElementById('detailDisputeBtn');
    disputeBtn.onclick = () => {
      detailDialog.close();
      openDisputeModal(profile);
    };

    detailDialog.showModal();
  } catch {
    showToast('Failed to load profile details.');
  }
}

// --- Report Modal Logic ---

function setGenderField(genderVal) {
  const genderSelect = document.getElementById('repGender');
  const customWrap = document.getElementById('repGenderCustomWrap');
  const customInput = document.getElementById('repGenderCustom');
  const knownOptions = Array.from(genderSelect.options).map((o) => o.value);

  if (!genderVal) {
    genderSelect.value = '';
    customWrap.hidden = true;
    customInput.value = '';
  } else if (knownOptions.includes(genderVal)) {
    genderSelect.value = genderVal;
    customWrap.hidden = genderVal !== 'Other';
    customInput.value = '';
  } else {
    genderSelect.value = 'Other';
    customWrap.hidden = false;
    customInput.value = genderVal;
  }
}

document.getElementById('repGender').addEventListener('change', (e) => {
  const customWrap = document.getElementById('repGenderCustomWrap');
  customWrap.hidden = e.target.value !== 'Other';
  if (e.target.value !== 'Other') {
    document.getElementById('repGenderCustom').value = '';
  }
});

function openReportModal(linkedProfile) {
  reportForm.reset();
  state.pendingPhotos = [];
  state.pendingProofs = [];
  state.linkedProfile = linkedProfile || null;
  formErrorBanner.hidden = true;
  matchSuggestionsBox.hidden = true;
  document.getElementById('repPhotosPreview').innerHTML = '';
  document.getElementById('repProofsPreview').innerHTML = '';
  document.getElementById('noPhotoHint').hidden = false;
  document.getElementById('repDate').max = getTodayLocalYYYYMMDD();

  const nameInput = document.getElementById('repName');
  const ageInput = document.getElementById('repAge');

  if (state.linkedProfile) {
    linkedProfileBanner.hidden = false;
    linkedProfileLabel.textContent = `${state.linkedProfile.name} (Age ${state.linkedProfile.age})`;
    nameInput.value = state.linkedProfile.name;
    nameInput.readOnly = true;
    ageInput.value = state.linkedProfile.age;
    setGenderField(state.linkedProfile.gender || '');
  } else {
    linkedProfileBanner.hidden = true;
    nameInput.readOnly = false;
    setGenderField('');
  }

  reportDialog.showModal();
}

document.getElementById('unlinkProfileBtn').addEventListener('click', () => {
  state.linkedProfile = null;
  linkedProfileBanner.hidden = true;
  const nameInput = document.getElementById('repName');
  nameInput.readOnly = false;
  nameInput.value = '';
  nameInput.focus();
});

// Check for existing person matches as user types name/age
let matchTimer = null;
async function checkExistingMatches() {
  if (state.linkedProfile) {
    matchSuggestionsBox.hidden = true;
    return;
  }
  const name = document.getElementById('repName').value.trim();
  const age = document.getElementById('repAge').value;
  if (name.length < 3) {
    matchSuggestionsBox.hidden = true;
    return;
  }
  try {
    const res = await fetch('/api/profiles/match-check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, age: age ? Number(age) : null })
    });
    const { matches } = await res.json();
    if (!matches || matches.length === 0) {
      matchSuggestionsBox.hidden = true;
      return;
    }
    matchSuggestionsBox.hidden = false;
    matchSuggestionsList.innerHTML = matches
      .map((m) => `
        <div class="match-item">
          <div class="match-item-info">
            ${m.photos[0] ? `<img src="${escapeHtml(m.photos[0].url)}" alt="">` : ''}
            <div>
              <strong>${escapeHtml(m.name)}</strong> (Age ${m.age}) &bull; ${m.reportCount} report${m.reportCount === 1 ? '' : 's'}
              ${m.isHighlyDangerous ? '<span class="inline-danger-pill">HIGHLY DANGEROUS</span>' : ''}
            </div>
          </div>
          <button type="button" class="btn btn-sm btn-primary" data-link-match="${escapeHtml(m.id)}" data-link-name="${escapeHtml(m.name)}" data-link-age="${m.age}" data-link-gender="${escapeHtml(m.gender || '')}">
            Link to This Person
          </button>
        </div>
      `)
      .join('');

    matchSuggestionsList.querySelectorAll('[data-link-match]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.linkedProfile = {
          id: btn.dataset.linkMatch,
          name: btn.dataset.linkName,
          age: Number(btn.dataset.linkAge),
          gender: btn.dataset.linkGender || ''
        };
        linkedProfileBanner.hidden = false;
        linkedProfileLabel.textContent = `${state.linkedProfile.name} (Age ${state.linkedProfile.age})`;
        document.getElementById('repName').value = state.linkedProfile.name;
        document.getElementById('repName').readOnly = true;
        document.getElementById('repAge').value = state.linkedProfile.age;
        setGenderField(state.linkedProfile.gender);
        matchSuggestionsBox.hidden = true;
      });
    });
  } catch {
    matchSuggestionsBox.hidden = true;
  }
}

document.getElementById('repName').addEventListener('input', () => {
  clearTimeout(matchTimer);
  matchTimer = setTimeout(checkExistingMatches, 260);
});
document.getElementById('repAge').addEventListener('input', () => {
  clearTimeout(matchTimer);
  matchTimer = setTimeout(checkExistingMatches, 260);
});

// Photos upload in Report Modal
document.getElementById('repPhotosInput').addEventListener('change', async (e) => {
  const files = Array.from(e.target.files || []);
  for (const file of files) {
    if (!file.type.startsWith('image/')) continue;
    try {
      const processed = await processImageFile(file);
      state.pendingPhotos.push(processed);
    } catch {
      // skip invalid file
    }
  }
  e.target.value = '';
  renderPendingPhotos();
});

function renderPendingPhotos() {
  const container = document.getElementById('repPhotosPreview');
  document.getElementById('noPhotoHint').hidden = state.pendingPhotos.length > 0;
  container.innerHTML = state.pendingPhotos
    .map((ph, idx) => `
      <div class="thumb-item">
        <img src="${ph.dataUrl}" alt="Upload preview ${idx + 1}" class="thumb-img">
        <button type="button" class="thumb-remove" data-remove-photo="${idx}" aria-label="Remove photo">&times;</button>
      </div>
    `)
    .join('');

  container.querySelectorAll('[data-remove-photo]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pendingPhotos.splice(Number(btn.dataset.removePhoto), 1);
      renderPendingPhotos();
    });
  });
}

// Proof upload in Report Modal (strips EXIF on image proof files via canvas too)
document.getElementById('repProofsInput').addEventListener('change', async (e) => {
  const files = Array.from(e.target.files || []);
  for (const file of files) {
    try {
      if (file.type && file.type.startsWith('image/')) {
        const cleaned = await processImageFile(file, 1400);
        state.pendingProofs.push({
          originalName: file.name,
          dataUrl: cleaned.dataUrl
        });
      } else {
        const dataUrl = await readFileAsDataUrl(file);
        state.pendingProofs.push({
          originalName: file.name,
          dataUrl
        });
      }
    } catch {
      // ignore unreadable
    }
  }
  e.target.value = '';
  renderPendingProofs();
});

function renderPendingProofs() {
  const container = document.getElementById('repProofsPreview');
  container.innerHTML = state.pendingProofs
    .map((pr, idx) => `
      <div class="file-pill">
        <span>${escapeHtml(pr.originalName)}</span>
        <button type="button" class="btn btn-sm btn-ghost" data-remove-proof="${idx}" aria-label="Remove proof">&times;</button>
      </div>
    `)
    .join('');

  container.querySelectorAll('[data-remove-proof]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pendingProofs.splice(Number(btn.dataset.removeProof), 1);
      renderPendingProofs();
    });
  });
}

// Form submission
reportForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  formErrorBanner.hidden = true;

  const categories = Array.from(reportForm.querySelectorAll('input[name="categories"]:checked')).map(
    (el) => el.value
  );

  const selectedGender = document.getElementById('repGender').value;
  const customGender = document.getElementById('repGenderCustom').value.trim();
  const genderValue = selectedGender === 'Other' ? (customGender || 'Other') : selectedGender;

  const incidentDate = document.getElementById('repDate').value;
  if (incidentDate && incidentDate > getTodayLocalYYYYMMDD()) {
    formErrorBanner.textContent = 'Incident date cannot be in the future.';
    formErrorBanner.hidden = false;
    return;
  }

  const payload = {
    existingProfileId: state.linkedProfile ? state.linkedProfile.id : null,
    name: document.getElementById('repName').value.trim(),
    age: Number(document.getElementById('repAge').value),
    gender: genderValue,
    aliases: document.getElementById('repAliases').value.trim(),
    locationHint: document.getElementById('repLocation').value.trim(),
    physicalDescription: document.getElementById('repPhysical').value.trim(),
    categories,
    statement: document.getElementById('repStatement').value.trim(),
    incidentDate,
    reporterAlias: document.getElementById('repAlias').value.trim(),
    proofNote: document.getElementById('repProofNote').value.trim(),
    photos: state.pendingPhotos,
    proofs: state.pendingProofs
  };

  const serializedPayload = JSON.stringify(payload);
  if (serializedPayload.length > 3.9 * 1024 * 1024) {
    formErrorBanner.textContent =
      'Total uploaded photos and proof files exceed the 3.9 MB request limit. Please upload fewer or smaller files.';
    formErrorBanner.hidden = false;
    return;
  }

  const submitBtn = document.getElementById('submitReportBtn');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Submitting...';

  try {
    const res = await fetch('/api/reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: serializedPayload
    });
    const data = await res.json();
    if (!res.ok) {
      formErrorBanner.textContent = data.error || 'Please check your report details.';
      formErrorBanner.hidden = false;
      return;
    }

    reportDialog.close();
    if (data.moderationStatus === 'pending') {
      showToast('Report received and placed in the Moderation Queue for safety review before publishing.');
    } else if (data.profile && data.profile.isHighlyDangerous) {
      showToast(`Report submitted. ${data.profile.name} has ${data.profile.reportCount} reports and is marked HIGHLY DANGEROUS.`);
    } else {
      showToast('Anonymous report submitted safely.');
    }
    await loadProfiles();
  } catch {
    formErrorBanner.textContent = 'Network error while submitting report.';
    formErrorBanner.hidden = false;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = 'Submit Anonymous Report';
  }
});

// --- Dispute / Takedown Request Logic ---

const disputeDialog = document.getElementById('disputeDialog');
const disputeForm = document.getElementById('disputeForm');
const disputeErrorBanner = document.getElementById('disputeErrorBanner');

function openDisputeModal(profile) {
  state.disputeTargetProfile = profile;
  disputeForm.reset();
  disputeErrorBanner.hidden = true;
  document.getElementById('disputeProfileLabel').textContent = `Requesting moderation review for: ${profile.name}`;
  disputeDialog.showModal();
}

disputeForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  disputeErrorBanner.hidden = true;
  if (!state.disputeTargetProfile) return;

  try {
    const res = await fetch('/api/disputes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profileId: state.disputeTargetProfile.id,
        reason: document.getElementById('disputeReason').value,
        details: document.getElementById('disputeDetails').value.trim(),
        contactHint: document.getElementById('disputeContact').value.trim()
      })
    });
    const data = await res.json();
    if (!res.ok) {
      disputeErrorBanner.textContent = data.error || 'Could not submit dispute.';
      disputeErrorBanner.hidden = false;
      return;
    }
    disputeDialog.close();
    showToast('Takedown / dispute request submitted for moderator review.');
  } catch {
    disputeErrorBanner.textContent = 'Network error submitting dispute.';
    disputeErrorBanner.hidden = false;
  }
});

// --- Moderator Console Logic ---

const moderatorDialog = document.getElementById('moderatorDialog');
const modLoginSection = document.getElementById('modLoginSection');
const modDashboardSection = document.getElementById('modDashboardSection');
const modLoginForm = document.getElementById('modLoginForm');
const modLoginError = document.getElementById('modLoginError');
const modTabContent = document.getElementById('modTabContent');

document.getElementById('openModeratorBtn').addEventListener('click', async () => {
  modLoginError.hidden = true;
  if (state.adminToken) {
    modLoginSection.hidden = true;
    modDashboardSection.hidden = false;
    await loadAdminDashboard();
  } else {
    modLoginSection.hidden = false;
    modDashboardSection.hidden = true;
  }
  moderatorDialog.showModal();
});

modLoginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  modLoginError.hidden = true;
  const password = document.getElementById('modPasswordInput').value;

  try {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    });
    const data = await res.json();
    if (!res.ok) {
      modLoginError.textContent = data.error || 'Authentication failed.';
      modLoginError.hidden = false;
      return;
    }
    state.adminToken = data.token;
    document.getElementById('modPasswordInput').value = '';
    modLoginSection.hidden = true;
    modDashboardSection.hidden = false;
    await loadAdminDashboard();
  } catch {
    modLoginError.textContent = 'Network error signing in.';
    modLoginError.hidden = false;
  }
});

document.getElementById('modLogoutBtn').addEventListener('click', () => {
  state.adminToken = '';
  state.adminDashboard = null;
  modDashboardSection.hidden = true;
  modLoginSection.hidden = false;
});

async function adminFetch(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: {
      ...(options.headers || {}),
      Authorization: `Bearer ${state.adminToken}`
    }
  });
  if (res.status === 401) {
    state.adminToken = '';
    modDashboardSection.hidden = true;
    modLoginSection.hidden = false;
    throw new Error('Session expired. Please sign in again.');
  }
  return res;
}

async function loadAdminDashboard() {
  try {
    const res = await adminFetch('/api/admin/dashboard');
    const data = await res.json();
    state.adminDashboard = data;
    document.getElementById('modPendingCount').textContent = data.pendingReports.length;
    const openDisputes = data.disputes.filter((d) => d.status === 'open').length;
    document.getElementById('modDisputesCount').textContent = openDisputes;
    document.getElementById('modRequireModerationToggle').checked = Boolean(data.moderationRequired);
    if (data.stats) renderStats(data.stats);
    renderModTab();
  } catch (err) {
    modTabContent.innerHTML = `<div class="alert-error">${escapeHtml(err.message)}</div>`;
  }
}

document.getElementById('modRequireModerationToggle').addEventListener('change', async (e) => {
  try {
    const res = await adminFetch('/api/admin/settings/moderation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: e.target.checked })
    });
    const data = await res.json();
    if (data.stats) renderStats(data.stats);
    showToast(`Pre-publication moderation ${data.moderationRequired ? 'enabled' : 'disabled'}.`);
  } catch (err) {
    showToast(err.message);
  }
});

document.querySelectorAll('[data-mod-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-mod-tab]').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.activeModTab = btn.dataset.modTab;
    renderModTab();
  });
});

function renderModTab() {
  const d = state.adminDashboard;
  if (!d) return;

  if (state.activeModTab === 'pending') {
    if (d.pendingReports.length === 0) {
      modTabContent.innerHTML = '<div class="empty-state">No reports currently awaiting moderation.</div>';
      return;
    }
    modTabContent.innerHTML = d.pendingReports
      .map((r) => `
        <div class="mod-card">
          <div class="mod-card-head">
            <strong>${escapeHtml(r.profileName)} (Age ${r.reportedAge}${r.profileGender ? `, ${escapeHtml(r.profileGender)}` : ''})</strong>
            <span class="modal-subtitle">Filed ${formatDate(r.createdAt)} &bull; ${escapeHtml(r.reporterAlias)}</span>
          </div>
          <div class="badge-row">
            ${r.categories.map((c) => `<span class="cat-badge ${catClass(c)}">${escapeHtml(c)}</span>`).join('')}
          </div>
          <p style="margin:0;font-size:0.9rem;">${escapeHtml(r.statement)}</p>
          ${r.proofNote ? `<p style="margin:0;font-size:0.82rem;color:var(--ink-muted);"><strong>Proof note:</strong> ${escapeHtml(r.proofNote)}</p>` : ''}
          ${r.photos.length > 0 ? `
            <div class="badge-row">
              ${r.photos.map((ph) => `<img src="${escapeHtml(ph.url)}?adminToken=${encodeURIComponent(state.adminToken)}" class="mod-thumb" alt="Pending upload">`).join('')}
            </div>
          ` : ''}
          <div class="mod-actions">
            <button type="button" class="btn btn-sm btn-primary" data-mod-report="${escapeHtml(r.id)}" data-decision="approved">Approve &amp; Publish</button>
            <button type="button" class="btn btn-sm btn-danger" data-mod-report="${escapeHtml(r.id)}" data-decision="rejected">Reject</button>
          </div>
        </div>
      `)
      .join('');
    return;
  }

  if (state.activeModTab === 'disputes') {
    if (d.disputes.length === 0) {
      modTabContent.innerHTML = '<div class="empty-state">No dispute or takedown requests submitted.</div>';
      return;
    }
    modTabContent.innerHTML = d.disputes
      .map((disp) => `
        <div class="mod-card">
          <div class="mod-card-head">
            <strong>${escapeHtml(disp.profileName)} — ${escapeHtml(disp.reason)}</strong>
            <span class="age-pill">${escapeHtml(disp.status.toUpperCase())}</span>
          </div>
          <p style="margin:0;font-size:0.88rem;">${escapeHtml(disp.details)}</p>
          ${disp.contactHint ? `<p style="margin:0;font-size:0.82rem;color:var(--ink-muted);">Contact: ${escapeHtml(disp.contactHint)}</p>` : ''}
          ${disp.status === 'open' ? `
            <div class="mod-actions">
              <button type="button" class="btn btn-sm btn-danger" data-resolve-dispute="${escapeHtml(disp.id)}" data-decision="upheld_removed">Uphold &amp; Remove Profile</button>
              <button type="button" class="btn btn-sm btn-secondary" data-resolve-dispute="${escapeHtml(disp.id)}" data-decision="dismissed">Dismiss Dispute</button>
            </div>
          ` : ''}
        </div>
      `)
      .join('');
    return;
  }

  if (state.activeModTab === 'profiles') {
    modTabContent.innerHTML = d.profiles
      .map((p) => `
        <div class="mod-card">
          <div class="mod-card-head">
            <strong>${escapeHtml(p.name)} (Age ${p.age}) &bull; ${p.reportCount} report(s)</strong>
            <span class="age-pill">Status: ${escapeHtml(p.moderationStatus.toUpperCase())}</span>
          </div>
          <div class="mod-actions">
            ${p.moderationStatus === 'removed'
              ? `<button type="button" class="btn btn-sm btn-primary" data-profile-status="${escapeHtml(p.id)}" data-status="approved">Restore Profile</button>`
              : `<button type="button" class="btn btn-sm btn-danger" data-profile-status="${escapeHtml(p.id)}" data-status="removed">Remove Profile</button>`}
          </div>
        </div>
      `)
      .join('');
    return;
  }

  if (state.activeModTab === 'audit') {
    modTabContent.innerHTML = d.auditLogs
      .map((log) => `
        <div class="mod-card">
          <div class="mod-card-head">
            <strong>${escapeHtml(log.action)}</strong>
            <span class="modal-subtitle">${formatDate(log.createdAt)} &bull; ${escapeHtml(log.moderator)}</span>
          </div>
          <p style="margin:0;font-size:0.82rem;color:var(--ink-muted);">${escapeHtml(log.target_type)}: ${escapeHtml(log.target_id)} ${log.notes ? `— ${escapeHtml(log.notes)}` : ''}</p>
        </div>
      `)
      .join('');
  }
}

modTabContent.addEventListener('click', async (e) => {
  const repBtn = e.target.closest('[data-mod-report]');
  if (repBtn) {
    try {
      await adminFetch(`/api/admin/reports/${encodeURIComponent(repBtn.dataset.modReport)}/moderate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: repBtn.dataset.decision })
      });
      showToast(`Report ${repBtn.dataset.decision}.`);
      await loadAdminDashboard();
      await loadProfiles();
    } catch (err) {
      showToast(err.message);
    }
    return;
  }

  const dispBtn = e.target.closest('[data-resolve-dispute]');
  if (dispBtn) {
    try {
      await adminFetch(`/api/admin/disputes/${encodeURIComponent(dispBtn.dataset.resolveDispute)}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: dispBtn.dataset.decision })
      });
      showToast('Dispute resolved.');
      await loadAdminDashboard();
      await loadProfiles();
    } catch (err) {
      showToast(err.message);
    }
    return;
  }

  const profBtn = e.target.closest('[data-profile-status]');
  if (profBtn) {
    try {
      await adminFetch(`/api/admin/profiles/${encodeURIComponent(profBtn.dataset.profileStatus)}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: profBtn.dataset.status })
      });
      showToast(`Profile status updated to ${profBtn.dataset.status}.`);
      await loadAdminDashboard();
      await loadProfiles();
    } catch (err) {
      showToast(err.message);
    }
  }
});

// Initial load
loadProfiles();
