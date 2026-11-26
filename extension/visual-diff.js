(function installDragonVisualDiff(root) {
  'use strict';

  // B2 perceptual comparator — a dependency-free PURE function shared by the
  // extension RPC (which decodes screenshots with browser-native APIs first) and
  // the Node acceptance suite (which feeds raw RGBA). Nothing here may touch
  // createImageBitmap/OffscreenCanvas or any browser global: importing this module
  // in Node must stay side-effect free so the comparator is unit-testable.
  //
  // Algorithm: average each 8x8 block, compare block averages by a per-channel
  // normalized distance (an average RGB delta of 255 maps to 1.0), and flag a
  // block when that distance crosses the normalized threshold. Antialias-only
  // dithering cancels inside a block average, so it never registers a change.
  const BLOCK_SIZE = 8;
  const DEFAULT_THRESHOLD = 0.05;

  function clampThreshold(value) {
    const n = Number(value);
    if (!Number.isFinite(n)) return DEFAULT_THRESHOLD;
    return Math.min(1, Math.max(0, n));
  }

  function asImage(image) {
    if (!image || typeof image !== 'object') throw new TypeError('visualDiff: image must be {width,height,data}');
    const width = image.width | 0;
    const height = image.height | 0;
    if (width <= 0 || height <= 0) throw new RangeError('visualDiff: image dimensions must be positive');
    if (!image.data || image.data.length < width * height * 4) throw new RangeError('visualDiff: image data too small for its dimensions');
    return { width, height, data: image.data };
  }

  // Mean RGB delta of one WxH block, normalized to [0,1]. Alpha is intentionally
  // excluded so fully-opaque screenshots compare on colour only.
  function blockDistance(base, current, x0, y0, bw, bh) {
    let sr = 0, sg = 0, sb = 0;
    const w = base.width;
    const a = base.data, b = current.data;
    for (let y = y0; y < y0 + bh; y++) {
      let i = (y * w + x0) * 4;
      for (let x = 0; x < bw; x++) {
        sr += a[i] - b[i];
        sg += a[i + 1] - b[i + 1];
        sb += a[i + 2] - b[i + 2];
        i += 4;
      }
    }
    const px = bw * bh;
    const dr = Math.abs(sr / px), dg = Math.abs(sg / px), db = Math.abs(sb / px);
    return (dr + dg + db) / (3 * 255);
  }

  // Greedy top-left maximal-rectangle merge over the flagged-block grid: grow a
  // run right along a block-row, then extend it down while every column stays
  // flagged. Deterministic — the same grid always yields the same rectangles.
  function mergeRegions(flags, cols, rows, width, height) {
    const used = new Array(cols * rows).fill(false);
    const regions = [];
    for (let by = 0; by < rows; by++) {
      for (let bx = 0; bx < cols; bx++) {
        const idx = by * cols + bx;
        if (!flags[idx] || used[idx]) continue;
        let ex = bx;
        while (ex + 1 < cols && flags[by * cols + (ex + 1)] && !used[by * cols + (ex + 1)]) ex++;
        let ey = by;
        for (let ny = by + 1; ny < rows; ny++) {
          let full = true;
          for (let nx = bx; nx <= ex; nx++) {
            const nidx = ny * cols + nx;
            if (!flags[nidx] || used[nidx]) { full = false; break; }
          }
          if (!full) break;
          ey = ny;
        }
        for (let ny = by; ny <= ey; ny++) for (let nx = bx; nx <= ex; nx++) used[ny * cols + nx] = true;
        const x = bx * BLOCK_SIZE;
        const y = by * BLOCK_SIZE;
        regions.push({
          x,
          y,
          w: Math.min((ex + 1) * BLOCK_SIZE, width) - x,
          h: Math.min((ey + 1) * BLOCK_SIZE, height) - y,
        });
      }
    }
    return regions;
  }

  function compareRgba(baseline, current, options) {
    const base = asImage(baseline);
    const cur = asImage(current);
    if (base.width !== cur.width || base.height !== cur.height) {
      throw new RangeError('visualDiff: images must share dimensions');
    }
    const threshold = clampThreshold(options && options.threshold);
    const cols = Math.ceil(base.width / BLOCK_SIZE);
    const rows = Math.ceil(base.height / BLOCK_SIZE);
    const flags = new Array(cols * rows).fill(false);
    let changed = 0;
    for (let by = 0; by < rows; by++) {
      for (let bx = 0; bx < cols; bx++) {
        const x0 = bx * BLOCK_SIZE, y0 = by * BLOCK_SIZE;
        const bw = Math.min(BLOCK_SIZE, base.width - x0);
        const bh = Math.min(BLOCK_SIZE, base.height - y0);
        if (blockDistance(base, cur, x0, y0, bw, bh) > threshold) {
          flags[by * cols + bx] = true;
          changed++;
        }
      }
    }
    const totalBlocks = cols * rows;
    const diffRatio = totalBlocks ? changed / totalBlocks : 0;
    const regions = changed ? mergeRegions(flags, cols, rows, base.width, base.height) : [];
    return { diffRatio, regions };
  }

  const api = Object.freeze({ BLOCK_SIZE, DEFAULT_THRESHOLD, clampThreshold, compareRgba });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonVisualDiff = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
