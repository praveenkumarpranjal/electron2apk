import { Buffer } from 'node:buffer';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

const { cases, names } = globalThis.__e2aParityInput;
const results = [];
const onBoa = typeof globalThis.__e2a !== 'undefined';
const base = path.join(os.tmpdir(), 'e2a-parity-' + crypto.randomUUID());
fs.mkdirSync(base, { recursive: true });
const digest = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

function code(operation) {
  try {
    operation();
    return 'OK';
  } catch (error) {
    return error.code || 'ERROR';
  }
}

function tree(root, dir = root) {
  return fs.readdirSync(dir).sort().flatMap((name) => {
    const entry = path.join(dir, name);
    const relative = entry.slice(root.length + 1).replace(/\\/g, '/');
    const stat = fs.statSync(entry);
    if (stat.isDirectory()) return [[relative, 'dir'], ...tree(root, entry)];
    return [[relative, 'file', stat.size, digest(fs.readFileSync(entry))]];
  });
}

async function observe(id, property, observation) {
  if (!names.includes(property)) return;
  try {
    results.push({ id, property, ok: true, value: await observation() });
  } catch (error) {
    results.push({ id, property, ok: false, code: error.code || 'ERROR' });
  }
}

for (let id = 0; id < cases.length; id++) {
  const vector = cases[id];
  const root = path.join(base, String(id));
  fs.mkdirSync(root);
  await observe(id, 'binarySha256', () => digest(Buffer.from(vector.bytes)));
  await observe(id, 'filesystemTree', () => {
    fs.mkdirSync(path.join(root, 'nested', 'spare'), { recursive: true });
    const folder = root + '/./nested//spare/../items/';
    fs.mkdirSync(folder, { recursive: true });
    const normal = path.join(root, 'nested', 'items');
    fs.writeFileSync(path.join(normal, 'alpha.txt'), 'a');
    fs.writeFileSync(path.join(normal, 'zeta.txt'), 'z');
    const target = path.join(normal, vector.name);
    const replacement = path.join(normal, 'replacement');
    const phases = [[vector.large, vector.fill], [vector.small, 17], [vector.medium, 197]];
    const checkpoints = phases.map(([length, fill]) => {
      fs.writeFileSync(target, Buffer.alloc(length, fill));
      const stat = fs.statSync(target);
      return [stat.isFile(), stat.isDirectory(), stat.size, digest(fs.readFileSync(target))];
    });
    fs.writeFileSync(replacement, Buffer.from(vector.bytes));
    fs.renameSync(replacement, target);
    const dirStat = fs.statSync(normal);
    const orderedNames = fs.readdirSync(normal).slice().sort();
    return {
      checkpoints,
      dirMeta: [dirStat.isDirectory(), !dirStat.isFile()],
      orderedNames,
      final: tree(root),
    };
  });
  await observe(id, 'filesystemErrors', () => {
    const entry = path.join(root, 'ordinary');
    fs.writeFileSync(entry, 'x');
    return {
      missing: code(() => fs.readFileSync(path.join(root, 'missing'))),
      exists: code(() => fs.mkdirSync(entry)),
      directory: code(() => fs.readFileSync(root)),
      directoryUtf8: code(() => fs.readFileSync(root, 'utf8')),
      writeDirectory: code(() => fs.writeFileSync(root, 'x')),
      readdirFile: code(() => fs.readdirSync(entry)),
      parent: code(() => fs.readFileSync(path.join(entry, 'child'))),
      statParent: code(() => fs.statSync(path.join(entry, 'child'))),
    };
  });
  await observe(id, 'sandboxContainment', () => {
    if (!onBoa) return 'EACCES';
    // This resolves inside the isolated host run directory but outside the runtime's allowed roots.
    return code(() => fs.writeFileSync(path.resolve(base, '..', '..', 'must-remain-absent-' + id), 'x'));
  });
  await observe(id, 'asyncOrder', async () => {
    const seen = ['sync'];
    await new Promise((resolve) => {
      setTimeout(() => { seen.push('timer'); resolve(); }, vector.delays[0]);
      Promise.resolve().then(() => seen.push('job'));
    });
    return seen;
  });
  await observe(id, 'ipcCorrelation', async () => Promise.all(vector.delays.map((delay, slot) =>
    new Promise((resolve) => setTimeout(() => {
      const fail = (vector.fill + slot) % 7 === 0;
      resolve(fail ? { slot, ok:false, error:'generated IPC failure' }
        : { slot, ok:true, data:[id, slot, vector.name, vector.bytes] });
    }, delay))
  )));
}
fs.rmSync(base, { recursive: true, force: true });
globalThis.__conformanceResultJson = JSON.stringify(results);
globalThis.__conformanceDone = true;
if (!onBoa) console.log(globalThis.__conformanceResultJson);
