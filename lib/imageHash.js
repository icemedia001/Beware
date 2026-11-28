'use strict';

const zlib = require('node:zlib');

/**
 * Computes a 256-bit difference hash (dHash) and a 4x4 RGB spatial vector
 * from raw RGBA pixel data. This exact math is mirrored in the browser client
 * using HTML5 Canvas so client-uploaded photos and seed photos match identically.
 *
 * @param {Uint8Array|Uint8ClampedArray} rgba - Raw RGBA pixels (width * height * 4)
 * @param {number} width
 * @param {number} height
 * @returns {{ dhash: string, colorVec: number[] }}
 */
function computeSignatureFromRGBA(rgba, width, height) {
  // 1. Sample 17x16 grayscale grid for 16x16 = 256-bit dHash
  const cols = 17;
  const rows = 16;
  const gray = new Float64Array(cols * rows);

  for (let y = 0; y < rows; y++) {
    const sy = Math.min(height - 1, Math.floor(((y + 0.5) / rows) * height));
    for (let x = 0; x < cols; x++) {
      const sx = Math.min(width - 1, Math.floor(((x + 0.5) / cols) * width));
      const idx = (sy * width + sx) * 4;
      const r = rgba[idx];
      const g = rgba[idx + 1];
      const b = rgba[idx + 2];
      gray[y * cols + x] = 0.299 * r + 0.587 * g + 0.114 * b;
    }
  }

  // Build 256-bit hash (64 hex chars)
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

  // 2. Compute 4x4 spatial average RGB color vector (48 floats normalized 0..1)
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

/**
 * Computes Hamming similarity (0..1) between two 64-char hex dHashes.
 */
function dhashSimilarity(hexA, hexB) {
  if (!hexA || !hexB || hexA.length !== hexB.length) return 0;
  let diffBits = 0;
  const totalBits = hexA.length * 4;
  for (let i = 0; i < hexA.length; i++) {
    const xor = parseInt(hexA[i], 16) ^ parseInt(hexB[i], 16);
    // popcount of 4-bit nibble
    diffBits += (xor & 1) + ((xor >> 1) & 1) + ((xor >> 2) & 1) + ((xor >> 3) & 1);
  }
  return 1 - diffBits / totalBits;
}

/**
 * Computes spatial RGB L1 similarity (0..1) between two 48-element vectors.
 */
function colorVecSimilarity(vecA, vecB) {
  if (!Array.isArray(vecA) || !Array.isArray(vecB) || vecA.length === 0 || vecA.length !== vecB.length) {
    return 0;
  }
  let diffSum = 0;
  for (let i = 0; i < vecA.length; i++) {
    diffSum += Math.abs(vecA[i] - vecB[i]);
  }
  return Math.max(0, 1 - diffSum / vecA.length);
}

/**
 * Combines structural dHash similarity (70%) and spatial color similarity (30%)
 * into a 0..100 visual similarity percentage.
 */
function computeVisualMatchScore(sigA, sigB) {
  const hashSim = dhashSimilarity(sigA.dhash, sigB.dhash);
  const colSim = colorVecSimilarity(sigA.colorVec, sigB.colorVec);
  // Exact byte/pixel match gives 100
  if (sigA.dhash === sigB.dhash && colSim > 0.995) return 100;
  const combined = hashSim * 0.7 + colSim * 0.3;
  return Math.round(combined * 100);
}

// --- Pure Node PNG Encoder for Seeded Sample Portraits ---

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function encodeRGBAtoPNG(rgba, width, height) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * stride;
    raw[rowStart] = 0; // filter none
    const srcStart = y * width * 4;
    raw.set(rgba.subarray(srcStart, srcStart + width * 4), rowStart + 1);
  }

  const compressed = zlib.deflateSync(raw);
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

/**
 * Generates a stylized, distinct raster PNG portrait silhouette for seeded profiles
 * along with its exact perceptual signature.
 */
function generatePortraitPNG(options) {
  const width = 240;
  const height = 240;
  const rgba = new Uint8Array(width * height * 4);

  const {
    bgTop = [30, 41, 59],
    bgBottom = [15, 23, 42],
    skin = [212, 163, 130],
    hair = [40, 30, 25],
    shirt = [71, 85, 105],
    accent = [190, 18, 60],
    hairStyle = 0, // 0: short, 1: tall/parted, 2: buzz, 3: curly/wide
    glasses = false,
    beard = false
  } = options;

  function setPixel(x, y, r, g, b, a = 255) {
    if (x < 0 || x >= width || y < 0 || y >= height) return;
    const idx = (y * width + x) * 4;
    rgba[idx] = r;
    rgba[idx + 1] = g;
    rgba[idx + 2] = b;
    rgba[idx + 3] = a;
  }

  for (let y = 0; y < height; y++) {
    const t = y / (height - 1);
    const br = Math.round(bgTop[0] * (1 - t) + bgBottom[0] * t);
    const bg = Math.round(bgTop[1] * (1 - t) + bgBottom[1] * t);
    const bb = Math.round(bgTop[2] * (1 - t) + bgBottom[2] * t);
    for (let x = 0; x < width; x++) {
      // Subtle diagonal texture
      const stripe = ((x + y) % 24 < 2) ? 6 : 0;
      setPixel(x, y, Math.min(255, br + stripe), Math.min(255, bg + stripe), Math.min(255, bb + stripe));
    }
  }

  // Shoulders / torso
  const cx = 120;
  for (let y = 160; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const dx = (x - cx) / 86;
      const dy = (y - 245) / 85;
      if (dx * dx + dy * dy <= 1) {
        const collar = Math.abs(x - cx) < 22 && y < 185;
        if (collar) {
          setPixel(x, y, accent[0], accent[1], accent[2]);
        } else {
          setPixel(x, y, shirt[0], shirt[1], shirt[2]);
        }
      }
    }
  }

  // Neck
  for (let y = 132; y < 178; y++) {
    for (let x = cx - 18; x <= cx + 18; x++) {
      setPixel(x, y, Math.max(0, skin[0] - 18), Math.max(0, skin[1] - 18), Math.max(0, skin[2] - 18));
    }
  }

  // Head oval
  const headY = 98;
  for (let y = 40; y < 155; y++) {
    for (let x = 65; x < 175; x++) {
      const dx = (x - cx) / 40;
      const dy = (y - headY) / 48;
      if (dx * dx + dy * dy <= 1) {
        setPixel(x, y, skin[0], skin[1], skin[2]);
      }
    }
  }

  // Hair variations
  for (let y = 30; y < 115; y++) {
    for (let x = 60; x < 180; x++) {
      const dx = (x - cx) / (hairStyle === 3 ? 48 : 42);
      const dy = (y - (hairStyle === 1 ? 74 : 80)) / (hairStyle === 1 ? 46 : 40);
      const inHead = ((x - cx) / 40) ** 2 + ((y - headY) / 48) ** 2 <= 1;
      const inHairCap = dx * dx + dy * dy <= 1;
      if (inHairCap && y < (hairStyle === 2 ? 72 : 84)) {
        setPixel(x, y, hair[0], hair[1], hair[2]);
      } else if (hairStyle === 3 && inHairCap && !inHead && y < 105) {
        setPixel(x, y, hair[0], hair[1], hair[2]);
      }
    }
  }

  // Eyes & eyebrows
  for (const ex of [cx - 15, cx + 15]) {
    for (let y = 92; y <= 97; y++) {
      for (let x = ex - 4; x <= ex + 4; x++) {
        setPixel(x, y, 25, 25, 30);
      }
    }
    for (let x = ex - 8; x <= ex + 8; x++) {
      setPixel(x, 86, hair[0], hair[1], hair[2]);
      setPixel(x, 87, hair[0], hair[1], hair[2]);
    }
  }

  if (glasses) {
    for (const ex of [cx - 15, cx + 15]) {
      for (let y = 89; y <= 101; y++) {
        for (let x = ex - 10; x <= ex + 10; x++) {
          if (y === 89 || y === 101 || x === ex - 10 || x === ex + 10) {
            setPixel(x, y, 20, 20, 25);
          }
        }
      }
    }
    for (let x = cx - 5; x <= cx + 5; x++) {
      setPixel(x, 94, 20, 20, 25);
    }
  }

  // Beard / jaw shading
  if (beard) {
    for (let y = 112; y < 150; y++) {
      for (let x = 75; x < 165; x++) {
        const dx = (x - cx) / 40;
        const dy = (y - headY) / 48;
        if (dx * dx + dy * dy <= 1 && (y > 125 || Math.abs(x - cx) > 26)) {
          setPixel(x, y, hair[0], hair[1], hair[2]);
        }
      }
    }
  }

  // Mouth
  for (let x = cx - 10; x <= cx + 10; x++) {
    setPixel(x, 126, 120, 65, 65);
    setPixel(x, 127, 120, 65, 65);
  }

  const buffer = encodeRGBAtoPNG(rgba, width, height);
  const signature = computeSignatureFromRGBA(rgba, width, height);
  return { buffer, signature };
}

module.exports = {
  computeSignatureFromRGBA,
  dhashSimilarity,
  colorVecSimilarity,
  computeVisualMatchScore,
  generatePortraitPNG
};
