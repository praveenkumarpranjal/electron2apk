import { Buffer } from 'node:buffer';
import path from 'node:path';
import url from 'node:url';
import EventEmitter from 'node:events';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';

const results = [];

function runSync(category, name, fn) {
  try {
    const val = fn();
    results.push({ category, name, ok: true, value: val === undefined ? null : val, errorCode: null });
  } catch (err) {
    results.push({ category, name, ok: false, value: null, errorCode: (err && err.code) || 'ERROR' });
  }
}

async function runAsync(category, name, fn) {
  try {
    const val = await fn();
    results.push({ category, name, ok: true, value: val === undefined ? null : val, errorCode: null });
  } catch (err) {
    results.push({ category, name, ok: false, value: null, errorCode: (err && err.code) || 'ERROR' });
  }
}

// 1. Buffer (10 vectors)
runSync('buffer', 'utf8 roundtrip ASCII', () => Buffer.from('electron2apk', 'utf8').toString('utf8'));
runSync('buffer', 'utf8 multibyte emoji/CJK', () => Buffer.from('⚡こんにちは€', 'utf8').toString('utf8'));
runSync('buffer', 'hex encode & decode', () => Buffer.from('deadbeef0102', 'hex').toString('hex'));
runSync('buffer', 'base64 1-byte remainder', () => {
  const b = Buffer.from('M', 'utf8').toString('base64');
  return [b, Buffer.from(b, 'base64').toString('utf8')];
});
runSync('buffer', 'base64 2-byte remainder', () => {
  const b = Buffer.from('Ma', 'utf8').toString('base64');
  return [b, Buffer.from(b, 'base64').toString('utf8')];
});
runSync('buffer', 'base64 3-byte aligned', () => {
  const b = Buffer.from('Man', 'utf8').toString('base64');
  return [b, Buffer.from(b, 'base64').toString('utf8')];
});
runSync('buffer', 'Buffer.alloc with fill', () => Buffer.alloc(6, 0x2a).toString('hex'));
runSync('buffer', 'Buffer.concat', () => Buffer.concat([Buffer.from('ab'), Buffer.from('cd'), Buffer.from('ef')]).toString('utf8'));
runSync('buffer', 'subarray slice toString', () => Buffer.from('0123456789').subarray(2, 7).toString('utf8'));
runSync('buffer', 'writeUInt32LE / readUInt32LE unsigned', () => {
  const b = Buffer.alloc(4);
  const nextOff = b.writeUInt32LE(0xdeadbeef, 0);
  return [nextOff, b.readUInt32LE(0), Buffer.isBuffer(b)];
});

// 2. Path POSIX (8 vectors)
runSync('path', 'join normalizes dot segments', () => path.posix.join('/a/b', './c', '../d/e.txt'));
runSync('path', 'join preserves leading relative ..', () => path.posix.join('..', 'foo', 'bar'));
runSync('path', 'dirname root & nested', () => [path.posix.dirname('/'), path.posix.dirname('/a/b/c.js'), path.posix.dirname('file.txt')]);
runSync('path', 'basename with & without ext', () => [path.posix.basename('/dir/app.drawio'), path.posix.basename('/dir/app.drawio', '.drawio')]);
runSync('path', 'extname standard & dotfile', () => [path.posix.extname('file.tar.gz'), path.posix.extname('.gitignore'), path.posix.extname('README')]);
runSync('path', 'normalize redundant slashes', () => path.posix.normalize('/a//b/./c/../d'));
runSync('path', 'isAbsolute check', () => [path.posix.isAbsolute('/foo'), path.posix.isAbsolute('foo/bar')]);
runSync('path', 'resolve relative from root', () => path.posix.resolve('/base', 'sub/../leaf.js'));

// 3. URL (4 vectors)
runSync('url', 'pathToFileURL -> fileURLToPath roundtrip', () => {
  const u = url.pathToFileURL('/tmp/hello world/diagram.drawio', { windows: false });
  return [u.href, url.fileURLToPath(u.href, { windows: false })];
});
runSync('url', 'fileURLToPath percent decoding', () => url.fileURLToPath('file:///a/b%20c/test%231.txt', { windows: false }));
runSync('url', 'url.format file pathname', () => url.format({ protocol: 'file:', slashes: true, pathname: '/app/index.html' }));
runSync('url', 'url.format query object', () => url.format({ protocol: 'https:', slashes: true, pathname: 'app/index.html', query: { dev: '1', mode: 'dark' } }));

// 4. Events (5 vectors)
runSync('events', 'on & emit multiple args', () => {
  const ee = new EventEmitter();
  const seen = [];
  ee.on('ping', (a, b) => seen.push(`${a}:${b}`));
  const ok1 = ee.emit('ping', 1, 'x');
  const ok2 = ee.emit('missing');
  return [ok1, ok2, seen];
});
runSync('events', 'once fires single time', () => {
  const ee = new EventEmitter();
  let count = 0;
  ee.once('init', (n) => { count += n; });
  ee.emit('init', 5);
  ee.emit('init', 99);
  return [count, ee.listenerCount('init')];
});
runSync('events', 'listener snapshot safe during emit', () => {
  const ee = new EventEmitter();
  const order = [];
  const second = () => order.push('second');
  ee.once('go', () => { order.push('first'); ee.removeListener('go', second); });
  ee.on('go', second);
  ee.emit('go');
  return order;
});
runSync('events', 'removeListener & listenerCount', () => {
  const ee = new EventEmitter();
  const fn = () => {};
  ee.on('ev', fn);
  const before = ee.listenerCount('ev');
  ee.removeListener('ev', fn);
  return [before, ee.listenerCount('ev')];
});
runSync('events', 'removeAllListeners', () => {
  const ee = new EventEmitter();
  ee.on('a', () => {}).on('a', () => {}).on('b', () => {});
  ee.removeAllListeners('a');
  return [ee.listenerCount('a'), ee.listenerCount('b')];
});

// 5. Zlib (4 vectors)
runSync('zlib', 'gzipSync / gunzipSync', () => {
  const src = Buffer.from('drawio-xml-diagram-payload-'.repeat(4), 'utf8');
  return zlib.gunzipSync(zlib.gzipSync(src)).toString('utf8') === src.toString('utf8');
});
runSync('zlib', 'deflateSync / inflateSync', () => {
  const src = Buffer.from('zlib-deflate-vector-123456', 'utf8');
  return zlib.inflateSync(zlib.deflateSync(src)).toString('utf8');
});
runSync('zlib', 'deflateRawSync / inflateRawSync', () => {
  const src = Buffer.from('raw-deflate-check', 'utf8');
  return zlib.inflateRawSync(zlib.deflateRawSync(src)).toString('utf8');
});
runSync('zlib', 'binary bytes roundtrip', () => {
  const src = Buffer.from([0, 1, 127, 128, 254, 255]);
  const out = zlib.gunzipSync(zlib.gzipSync(src));
  return out.toString('hex');
});

// 6. Crypto (3 vectors)
runSync('crypto', 'sha256 empty string NIST vector', () => crypto.createHash('sha256').update('').digest('hex'));
runSync('crypto', 'sha256 multi-chunk streaming digest', () => crypto.createHash('sha256').update('electron').update('2').update('apk').digest('hex'));
runSync('crypto', 'randomUUID RFC 4122 v4 format', () => {
  const u = crypto.randomUUID();
  return /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(u);
});

// 7. Filesystem sync & promises (8 vectors)
const suiteDir = path.join(os.tmpdir(), 'e2a-conf-' + crypto.randomUUID());
fs.mkdirSync(suiteDir, { recursive: true });

runSync('fs', 'writeFileSync / readFileSync utf8', () => {
  const f = path.join(suiteDir, 'note.txt');
  fs.writeFileSync(f, 'hello conformance', 'utf8');
  return fs.readFileSync(f, 'utf8');
});
runSync('fs', 'writeFileSync / readFileSync binary Buffer', () => {
  const f = path.join(suiteDir, 'bin.dat');
  fs.writeFileSync(f, Buffer.from('00ff7f80', 'hex'));
  const got = fs.readFileSync(f);
  return [Buffer.isBuffer(got), got.toString('hex')];
});
runSync('fs', 'missing file sets ENOENT code', () => {
  fs.readFileSync(path.join(suiteDir, 'does-not-exist.txt'), 'utf8');
  return 'unexpected-success';
});
runSync('fs', 'readdirSync sorted listing', () => {
  fs.writeFileSync(path.join(suiteDir, 'b.txt'), 'b');
  fs.writeFileSync(path.join(suiteDir, 'a.txt'), 'a');
  return fs.readdirSync(suiteDir).filter((x) => x === 'a.txt' || x === 'b.txt').sort();
});
runSync('fs', 'renameSync & existsSync', () => {
  const a = path.join(suiteDir, 'old.txt');
  const b = path.join(suiteDir, 'new.txt');
  fs.writeFileSync(a, 'moved');
  fs.renameSync(a, b);
  return [fs.existsSync(a), fs.existsSync(b), fs.readFileSync(b, 'utf8')];
});
runSync('fs', 'statSync isFile / isDirectory / size', () => {
  const stFile = fs.statSync(path.join(suiteDir, 'note.txt'));
  const stDir = fs.statSync(suiteDir);
  return [stFile.isFile(), stFile.isDirectory(), stFile.size, stDir.isDirectory(), typeof stFile.mtimeMs];
});

await runAsync('fs', 'fsPromises FileHandle open / writeFile / sync / close', async () => {
  const fp = path.join(suiteDir, 'fh.drawio');
  const fh = await fsPromises.open(fp, 'w');
  await fsPromises.writeFile(fh, '<mxfile host="Electron"/>', 'utf8');
  await fh.sync();
  await fh.close();
  await fsPromises.access(fp);
  return await fsPromises.readFile(fp, 'utf8');
});

await runAsync('fs', 'fsPromises.realpath throws ENOENT on missing file', async () => {
  await fsPromises.realpath(path.join(suiteDir, 'nope.xml'));
  return 'unexpected';
});

// 8. Async microtask + timer ordering (4 vectors)
await runAsync('timers', 'microtasks flush before setTimeout(0)', () => new Promise((resolve) => {
  const log = [];
  setTimeout(() => {
    log.push('timeout');
    resolve(log);
  }, 5);
  Promise.resolve().then(() => log.push('promise'));
  process.nextTick(() => log.push('nextTick'));
  log.push('sync');
}));

await runAsync('timers', 'clearTimeout prevents callback', () => new Promise((resolve) => {
  let fired = false;
  const id = setTimeout(() => { fired = true; }, 5);
  clearTimeout(id);
  setTimeout(() => resolve(fired), 25);
}));

await runAsync('timers', 'setInterval + clearInterval stops cleanly', () => new Promise((resolve) => {
  let ticks = 0;
  const id = setInterval(() => {
    ticks += 1;
    if (ticks === 2) {
      clearInterval(id);
      setTimeout(() => resolve(ticks), 25);
    }
  }, 5);
}));

runSync('fs', 'cleanup temp conformance dir', () => {
  fs.rmSync(suiteDir, { recursive: true, force: true });
  return !fs.existsSync(suiteDir);
});

const jsonOut = JSON.stringify(results);
globalThis.__conformanceResultJson = jsonOut;
globalThis.__conformanceDone = true;

if (typeof globalThis.__e2a === 'undefined') {
  console.log(jsonOut);
}
