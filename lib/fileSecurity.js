'use strict';

const ALLOWED_PROOF_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'application/pdf',
  'text/plain',
  'audio/mpeg',
  'audio/wav',
  'audio/mp4'
]);

const ALLOWED_PHOTO_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif'
]);

const MIME_TO_EXT = {
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/webp': '.webp',
  'image/gif': '.gif',
  'application/pdf': '.pdf',
  'text/plain': '.txt',
  'audio/mpeg': '.mp3',
  'audio/wav': '.wav',
  'audio/mp4': '.m4a'
};

/**
 * Detects file type from binary magic bytes rather than trusting client-provided headers.
 */
function detectMimeFromBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return null;

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'image/png';
  }

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'image/jpeg';
  }

  // GIF: GIF87a / GIF89a
  if (
    buf.length >= 6 &&
    (buf.subarray(0, 6).toString('ascii') === 'GIF87a' ||
      buf.subarray(0, 6).toString('ascii') === 'GIF89a')
  ) {
    return 'image/gif';
  }

  // WebP: RIFF....WEBP
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }

  // PDF: %PDF-
  if (buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'application/pdf';
  }

  // WAV: RIFF....WAVE
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WAVE'
  ) {
    return 'audio/wav';
  }

  // MP3: ID3 or MPEG frame sync
  if (
    (buf.length >= 3 && buf.subarray(0, 3).toString('ascii') === 'ID3') ||
    (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0)
  ) {
    return 'audio/mpeg';
  }

  // MP4 / M4A: ....ftyp
  if (buf.length >= 8 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    return 'audio/mp4';
  }

  // Plain UTF-8 text (reject control bytes / HTML tags like <script or <html)
  let isPrintableText = true;
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    const b = buf[i];
    if (b === 0 || (b < 0x09) || (b > 0x0d && b < 0x20)) {
      isPrintableText = false;
      break;
    }
  }
  if (isPrintableText) {
    return 'text/plain';
  }

  return null;
}

/**
 * Strips EXIF, XMP, ICC/comments, and other APP1-APP15 / COM markers from JPEG buffers
 * so GPS coordinates, camera serials, and timestamps are removed.
 */
function stripJpegMetadata(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return buf;
  const chunks = [buf.subarray(0, 2)]; // SOI
  let pos = 2;

  while (pos + 1 < buf.length) {
    if (buf[pos] !== 0xff) {
      // Unexpected byte; return original safely rather than corrupting image
      return buf;
    }
    while (pos < buf.length && buf[pos] === 0xff) pos++;
    if (pos >= buf.length) break;

    const marker = buf[pos];
    pos++;

    // EOI or SOS (Start of Scan: remaining bytes are entropy-coded image data)
    if (marker === 0xd9) {
      chunks.push(Buffer.from([0xff, 0xd9]));
      break;
    }
    if (marker === 0xda) {
      chunks.push(Buffer.from([0xff, marker]), buf.subarray(pos));
      break;
    }
    // Standalone markers (RST0..RST7, TEM)
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01 || marker === 0x00) {
      chunks.push(Buffer.from([0xff, marker]));
      continue;
    }

    if (pos + 1 >= buf.length) break;
    const segLen = buf.readUInt16BE(pos);
    if (segLen < 2 || pos + segLen > buf.length) return buf;

    // Strip APP1..APP15 (0xE1..0xEF, includes EXIF/XMP/Adobe) and COM (0xFE)
    const shouldStrip = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (!shouldStrip) {
      chunks.push(Buffer.from([0xff, marker]), buf.subarray(pos, pos + segLen));
    }
    pos += segLen;
  }

  return Buffer.concat(chunks);
}

/**
 * Strips ancillary metadata chunks (eXIf, tEXt, zTXt, iTXt, tIME) from PNG buffers.
 */
function stripPngMetadata(buf) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (buf.length < 8 || !buf.subarray(0, 8).equals(sig)) return buf;

  const stripTypes = new Set(['eXIf', 'tEXt', 'zTXt', 'iTXt', 'tIME']);
  const chunks = [sig];
  let pos = 8;

  while (pos + 12 <= buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString('ascii');
    const totalChunkLen = 12 + len;
    if (pos + totalChunkLen > buf.length) return buf;

    if (!stripTypes.has(type)) {
      chunks.push(buf.subarray(pos, pos + totalChunkLen));
    }
    pos += totalChunkLen;
    if (type === 'IEND') break;
  }

  return Buffer.concat(chunks);
}

/**
 * Validates base64 file data using magic bytes, enforces size caps,
 * and strips metadata from JPEG/PNG images.
 */
function sanitizeUploadedFile(dataUrlOrBase64, kind = 'proof') {
  const maxBytes = kind === 'photo' ? 2.5 * 1024 * 1024 : 3.5 * 1024 * 1024;
  let declaredMime = '';
  let base64Data = String(dataUrlOrBase64 || '');

  const match = /^data:([^;]+);base64,(.+)$/s.exec(base64Data);
  if (match) {
    declaredMime = match[1].toLowerCase().trim();
    base64Data = match[2];
  }

  let buffer = Buffer.from(base64Data, 'base64');
  if (buffer.length === 0) {
    const err = new Error('Uploaded file is empty.');
    err.statusCode = 400;
    throw err;
  }
  if (buffer.length > maxBytes) {
    const err = new Error(
      `Uploaded ${kind} exceeds the ${(maxBytes / (1024 * 1024)).toFixed(1)} MB size limit.`
    );
    err.statusCode = 413;
    throw err;
  }

  const detectedMime = detectMimeFromBuffer(buffer);
  const allowedSet = kind === 'photo' ? ALLOWED_PHOTO_MIMES : ALLOWED_PROOF_MIMES;

  if (!detectedMime || !allowedSet.has(detectedMime)) {
    const err = new Error(
      kind === 'photo'
        ? 'Unsupported or invalid image format. Allowed: PNG, JPEG, WebP, GIF.'
        : 'Unsupported proof file format. Allowed: PNG, JPEG, WebP, GIF, PDF, TXT, MP3, WAV, M4A.'
    );
    err.statusCode = 400;
    throw err;
  }

  // Reject HTML disguised as text/plain
  if (detectedMime === 'text/plain' && declaredMime.includes('html')) {
    const err = new Error('HTML files are not permitted as proof uploads.');
    err.statusCode = 400;
    throw err;
  }

  if (detectedMime === 'image/jpeg') {
    buffer = stripJpegMetadata(buffer);
  } else if (detectedMime === 'image/png') {
    buffer = stripPngMetadata(buffer);
  }

  return {
    buffer,
    mimeType: detectedMime,
    ext: MIME_TO_EXT[detectedMime] || '.bin',
    size: buffer.length
  };
}

/**
 * Simple in-memory sliding-window rate limiter keyed by IP + bucket.
 */
function createRateLimiter(options = {}) {
  const buckets = new Map();
  const maxEntries = options.maxEntries || 10000;

  function check(key, limit, windowMs) {
    const now = Date.now();
    if (buckets.size > maxEntries) {
      for (const [k, entry] of buckets.entries()) {
        if (entry.resetAt <= now) buckets.delete(k);
      }
    }

    let entry = buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }
    entry.count += 1;

    return {
      allowed: entry.count <= limit,
      remaining: Math.max(0, limit - entry.count),
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
    };
  }

  return { check };
}

module.exports = {
  detectMimeFromBuffer,
  stripJpegMetadata,
  stripPngMetadata,
  sanitizeUploadedFile,
  createRateLimiter
};
