// WebView budget measurement for VoltPad on an attached Android device or emulator.
// Scenarios per run: cold launch, 15 s warm idle, note editing, 100-call IPC benchmark.
// Samples app and WebView renderer PSS (dumpsys meminfo) and long animation frames / long tasks
// (PerformanceObserver through WebView DevTools). Needs a debuggable WebView (userdebug/emulator).
// usage: node scripts/webview-budget.mjs <label> <apk> [runs=3] [outDir=dist/webview-budget]
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const [label, apk, runsArg, outDir = 'dist/webview-budget'] = process.argv.slice(2);
const RUNS = Number(runsArg || 3);
const ADB = process.env.ANDROID_HOME ? `${process.env.ANDROID_HOME}/platform-tools/adb` : 'adb';
const PKG = 'dev.kirowin.voltpad';
const ACT = `${PKG}/dev.electron2apk.runtime.MainActivity`;
const adb = (...a) => execFileSync(ADB, a, { encoding: 'utf8' }).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sandboxed() {
  return new Set(adb('shell', 'ps', '-A', '-o', 'PID,NAME').split('\n').filter((l) => l.includes('sandboxed_process')).map((l) => l.trim().split(/\s+/)[0]));
}
function pss(pid) {
  if (!pid) return null;
  const m = adb('shell', 'dumpsys', 'meminfo', String(pid)).match(/TOTAL PSS:\s+(\d+)/);
  return m ? Number(m[1]) : null;
}
async function cdp(port) {
  const pages = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  const page = pages.find((p) => p.type === 'page' && p.url.startsWith('https://appassets.electron2apk.local'));
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0; const waiting = new Map();
  ws.onmessage = (m) => { const msg = JSON.parse(m.data); if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); } };
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; waiting.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.result?.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description || r.result.exceptionDetails.text);
    return r.result.result.value;
  };
  return { ev, close: () => ws.close() };
}

const OBSERVE = `(() => {
  window.__lt = [];
  const rec = (e) => __lt.push({ type: e.entryType, d: Math.round(e.duration), s: Math.round(e.startTime),
    scripts: (e.scripts || []).map((x) => ({ url: x.sourceURL.split('/').pop(), pos: x.sourceCharPosition, fn: x.sourceFunctionName, inv: x.invoker, d: Math.round(x.duration) })) });
  new PerformanceObserver((l) => l.getEntries().forEach(rec)).observe({ type: 'long-animation-frame', buffered: true });
  new PerformanceObserver((l) => l.getEntries().forEach(rec)).observe({ type: 'longtask' });
  return Math.round(performance.now());
})()`;
const since = (t) => `JSON.stringify(__lt.filter((e) => e.s >= ${t}))`;

const device = {
  model: adb('shell', 'getprop', 'ro.product.model'), android: adb('shell', 'getprop', 'ro.build.version.release'),
  abi: adb('shell', 'getprop', 'ro.product.cpu.abi'), kind: adb('shell', 'getprop', 'ro.kernel.qemu') === '1' ? 'emulator' : 'physical',
  webview: (adb('shell', 'dumpsys', 'webviewupdate').match(/Current WebView package \(name, version\): \(([^)]+)\)/) || [])[1],
};
const apkSha = createHash('sha256').update(readFileSync(apk)).digest('hex');
adb('install', '-r', apk);
const runs = [];
for (let r = 0; r < RUNS; r++) {
  adb('shell', 'am', 'force-stop', PKG); await sleep(1500);
  const before = sandboxed();
  const start = adb('shell', 'am', 'start', '-W', '-n', ACT);
  const totalTime = Number((start.match(/TotalTime: (\d+)/) || [])[1]);
  await sleep(5000);
  const pid = adb('shell', 'pidof', PKG);
  const fresh = [...sandboxed()].filter((p) => !before.has(p));
  const renderer = fresh.length === 1 ? fresh[0] : null;
  adb('forward', '--remove-all'); adb('forward', 'tcp:9223', `localabstract:webview_devtools_remote_${pid}`);
  const c = await cdp(9223);
  const attachedAt = await c.ev(OBSERVE);
  await sleep(300);
  const run = { run: r + 1, pid, renderer, totalTimeMs: totalTime, scenarios: {} };
  const sample = (name, extra = {}) => { run.scenarios[name] = { appPssKb: pss(pid), rendererPssKb: pss(renderer), ...extra }; };
  sample('cold', { longFrames: JSON.parse(await c.ev(`JSON.stringify(__lt.filter((e) => e.s < ${attachedAt}))`)) });

  let t0 = await c.ev('Math.round(performance.now())');
  await sleep(15000);
  sample('idle', { windowMs: 15000, longFrames: JSON.parse(await c.ev(since(t0))) });

  t0 = await c.ev(`(() => { const b = document.getElementById('note-body'); b.scrollIntoView({block:'center'}); b.focus(); window.__len0 = b.value.length; return Math.round(performance.now()); })()`);
  await sleep(800);
  for (const chunk of ['Budget%srun%snote%sediting%sscenario.', '%sSecond%schunk%sof%styped%stext%sfor%sthe%seditor.', '%sThird%schunk%s0123456789.']) { adb('shell', 'input', 'text', chunk); await sleep(400); }
  await sleep(2000);
  const typed = await c.ev(`document.getElementById('note-body').value.length - window.__len0`);
  sample('edit', { typedChars: typed, longFrames: JSON.parse(await c.ev(since(t0))) });
  await c.ev(`(() => { document.activeElement && document.activeElement.blur(); document.getElementById('note-body').value=''; })()`);

  t0 = await c.ev(`(() => { document.getElementById('btn-bench').click(); return Math.round(performance.now()); })()`);
  let bench = '';
  for (let i = 0; i < 60 && !/round-trips completed/.test(bench); i++) { await sleep(500); bench = await c.ev(`document.getElementById('bench-out').textContent`); }
  await sleep(1000);
  sample('ipcBench', { result: bench, longFrames: JSON.parse(await c.ev(since(t0))) });
  run.telemetry = await c.ev(`window.__electron2apk ? new Promise((r) => { const t = setTimeout(() => r(null), 5000); Promise.resolve(window.__electron2apk.getTelemetry()).then((v) => { clearTimeout(t); r(v); }); }) : null`);
  c.close();
  runs.push(run);
  process.stderr.write(`[${label}] run ${r + 1}: launch ${totalTime} ms, app ${run.scenarios.cold.appPssKb} KB, renderer ${run.scenarios.cold.rendererPssKb} KB\n`);
}
const out = { label, apk, apkSha256: apkSha, device, sampledAt: new Date().toISOString(), runs };
mkdirSync(outDir, { recursive: true });
writeFileSync(`${outDir}/budget-${label}.json`, JSON.stringify(out, null, 1));
console.log(`${outDir}/budget-${label}.json`);
