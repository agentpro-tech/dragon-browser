'use strict';
// BA-1.10 FR-N1.1: read what an APK is (package name, version, native ABIs) from the file itself,
// without Android build tools on the user's Mac. An APK is a zip; AndroidManifest.xml inside it is
// Android's binary XML (a string pool, then start-tag chunks whose attributes point into the pool).
const fs = require('node:fs');
const zlib = require('node:zlib');

function zipEntries(buf) {
  // End of central directory: signature 0x06054b50 within the last 64 KiB + 22 bytes.
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw Object.assign(new Error('not a zip file'), { code: 'APP_WRONG_BUILD' });
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const entries = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) break;
    const method = buf.readUInt16LE(off + 10), csize = buf.readUInt32LE(off + 20), nameLen = buf.readUInt16LE(off + 28), extraLen = buf.readUInt16LE(off + 30), commentLen = buf.readUInt16LE(off + 32), local = buf.readUInt32LE(off + 42);
    entries.push({ name: buf.toString('utf8', off + 46, off + 46 + nameLen), method, csize, local });
    off += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}
function readEntry(buf, e) {
  const nameLen = buf.readUInt16LE(e.local + 26), extraLen = buf.readUInt16LE(e.local + 28);
  const data = buf.subarray(e.local + 30 + nameLen + extraLen, e.local + 30 + nameLen + extraLen + e.csize);
  return e.method === 0 ? data : zlib.inflateRawSync(data);
}

function stringPool(b, off) {
  const count = b.readUInt32LE(off + 8), flags = b.readUInt32LE(off + 16), stringsStart = b.readUInt32LE(off + 20);
  const utf8 = (flags & (1 << 8)) !== 0;
  const out = [];
  for (let i = 0; i < count; i++) {
    let p = off + stringsStart + b.readUInt32LE(off + 28 + i * 4);
    if (utf8) {
      let n = b[p++]; if (n & 0x80) p++; // utf-16 length (skipped)
      let len = b[p++]; if (len & 0x80) len = ((len & 0x7f) << 8) | b[p++];
      out.push(b.toString('utf8', p, p + len));
    } else {
      let len = b.readUInt16LE(p); p += 2; if (len & 0x8000) { len = ((len & 0x7fff) << 16) | b.readUInt16LE(p); p += 2; }
      out.push(b.toString('utf16le', p, p + len * 2));
    }
  }
  return out;
}

// Returns the attributes of the <manifest> element, by attribute name.
function manifestAttrs(b) {
  if (b.readUInt16LE(0) !== 0x0003) throw Object.assign(new Error('AndroidManifest.xml is not binary XML'), { code: 'APP_WRONG_BUILD' });
  let off = b.readUInt16LE(2); let pool = null;
  while (off < b.length) {
    const type = b.readUInt16LE(off), headerSize = b.readUInt16LE(off + 2), size = b.readUInt32LE(off + 4);
    if (type === 0x0001) pool = stringPool(b, off);
    if (type === 0x0102 && pool) { // start tag
      const name = pool[b.readUInt32LE(off + 20)];
      if (name === 'manifest') {
        const attrStart = b.readUInt16LE(off + 24), attrSize = b.readUInt16LE(off + 26), attrCount = b.readUInt16LE(off + 28);
        const attrs = {};
        for (let i = 0; i < attrCount; i++) {
          const a = off + 16 + attrStart + i * attrSize;
          const an = pool[b.readUInt32LE(a + 4)], raw = b.readInt32LE(a + 8), dataType = b[a + 15], data = b.readUInt32LE(a + 16);
          attrs[an] = raw >= 0 ? pool[raw] : dataType === 0x10 || dataType === 0x11 ? data : data;
        }
        return attrs;
      }
    }
    if (!size || headerSize === 0) break;
    off += size;
  }
  throw Object.assign(new Error('no <manifest> element'), { code: 'APP_WRONG_BUILD' });
}

// Reads only the zip's directory and the manifest entry, not the whole APK (a game can be
// hundreds of MB; Neon 19/11).
function readAt(fd, pos, len) { const b = Buffer.alloc(len); const n = fs.readSync(fd, b, 0, len, pos); return b.subarray(0, n); }
function apkInfo(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const tailLen = Math.min(size, 65557);
    const tail = readAt(fd, size - tailLen, tailLen);
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) throw Object.assign(new Error('not a zip file'), { code: 'APP_WRONG_BUILD' });
    const cdSize = tail.readUInt32LE(eocd + 12), cdOff = tail.readUInt32LE(eocd + 16);
    if (cdOff + cdSize > size) throw Object.assign(new Error('broken zip directory'), { code: 'APP_WRONG_BUILD' });
    // A buffer that holds the directory at its own offset, so zipEntries can read it unchanged.
    const cd = readAt(fd, cdOff, cdSize + 22);
    const view = Buffer.alloc(cdSize + 22); cd.copy(view, 0, 0, cdSize); tail.copy(view, cdSize, eocd, eocd + 22); view.writeUInt32LE(0, cdSize + 16);
    const entries = zipEntries(view).map((e) => e);
    const man = entries.find((e) => e.name === 'AndroidManifest.xml');
    if (!man) throw Object.assign(new Error('no AndroidManifest.xml: not an APK'), { code: 'APP_WRONG_BUILD' });
    const head = readAt(fd, man.local, 30);
    const dataStart = man.local + 30 + head.readUInt16LE(26) + head.readUInt16LE(28);
    const data = readAt(fd, dataStart, man.csize);
    const attrs = manifestAttrs(man.method === 0 ? data : zlib.inflateRawSync(data));
    const abis = [...new Set(entries.map((e) => /^lib\/([^/]+)\/[^/]+\.so$/.exec(e.name)).filter(Boolean).map((m) => m[1]))];
    return { appId: attrs.package, version: attrs.versionName != null ? String(attrs.versionName) : null, versionCode: attrs.versionCode != null ? Number(attrs.versionCode) : null, abis };
  } finally { fs.closeSync(fd); }
}
function apkInfoWhole(file) {
  const buf = fs.readFileSync(file);
  const entries = zipEntries(buf);
  const man = entries.find((e) => e.name === 'AndroidManifest.xml');
  if (!man) throw Object.assign(new Error('no AndroidManifest.xml: not an APK'), { code: 'APP_WRONG_BUILD' });
  const attrs = manifestAttrs(readEntry(buf, man));
  const abis = [...new Set(entries.map((e) => /^lib\/([^/]+)\/[^/]+\.so$/.exec(e.name)).filter(Boolean).map((m) => m[1]))];
  return { appId: attrs.package, version: attrs.versionName != null ? String(attrs.versionName) : null, versionCode: attrs.versionCode != null ? Number(attrs.versionCode) : null, abis };
}

module.exports = { apkInfo, apkInfoWhole, zipEntries };
