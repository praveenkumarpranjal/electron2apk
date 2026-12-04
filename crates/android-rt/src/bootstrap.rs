pub const JS_BOOTSTRAP: &str = r#"
(function () {
  const osInfo = JSON.parse(__e2a.osInfo());

  globalThis.console = {
    log: (...args) => __e2a.log('info', args.map(String).join(' ')),
    info: (...args) => __e2a.log('info', args.map(String).join(' ')),
    warn: (...args) => __e2a.log('warn', args.map(String).join(' ')),
    error: (...args) => __e2a.log('error', args.map(String).join(' ')),
    debug: (...args) => __e2a.log('info', args.map(String).join(' ')),
  };

  function wrapHostError(err) {
    const e = err instanceof Error ? err : new Error(String(err));
    if (!e.code && e.message) {
      const m = /^(ENOENT|EIO|EACCES|EPERM|EEXIST|EISDIR|ENOTDIR|ENOTEMPTY|EINVAL)\b/.exec(e.message);
      if (m) e.code = m[1];
    }
    return e;
  }

  class EventEmitter {
    constructor() { this._ev = new Map(); }
    on(name, fn) {
      const k = String(name);
      if (!this._ev.has(k)) this._ev.set(k, []);
      this._ev.get(k).push(fn);
      return this;
    }
    addListener(n, fn) { return this.on(n, fn); }
    once(name, fn) {
      const wrap = (...a) => { this.removeListener(name, wrap); fn(...a); };
      return this.on(name, wrap);
    }
    off(name, fn) { return this.removeListener(name, fn); }
    removeListener(name, fn) {
      const list = this._ev.get(String(name));
      if (!list) return this;
      const i = list.indexOf(fn);
      if (i >= 0) list.splice(i, 1);
      return this;
    }
    removeAllListeners(name) {
      if (name === undefined) this._ev.clear();
      else this._ev.delete(String(name));
      return this;
    }
    emit(name, ...args) {
      const list = this._ev.get(String(name));
      if (!list || list.length === 0) return false;
      for (const fn of [...list]) fn(...args);
      return true;
    }
    listenerCount(name) {
      const list = this._ev.get(String(name));
      return list ? list.length : 0;
    }
  }

  // Real Rust event-loop timers
  const timerCallbacks = new Map();
  let nextTimerId = 1;
  globalThis.__e2aFireTimers = (ids) => {
    for (const id of ids) {
      const entry = timerCallbacks.get(id);
      if (!entry) continue;
      if (!entry.repeat) timerCallbacks.delete(id);
      try {
        entry.fn(...entry.args);
      } catch (err) {
        console.error('Timer callback error:', err && (err.stack || err));
      }
    }
  };
  globalThis.setTimeout = (fn, ms = 0, ...args) => {
    const id = nextTimerId++;
    if (typeof fn === 'function') {
      timerCallbacks.set(id, { fn, args, repeat: false });
      __e2a.scheduleTimer(id, Math.max(0, Number(ms) || 0), false);
    }
    return id;
  };
  globalThis.clearTimeout = (id) => {
    timerCallbacks.delete(Number(id));
    __e2a.cancelTimer(Number(id) || 0);
  };
  globalThis.setInterval = (fn, ms = 16, ...args) => {
    const id = nextTimerId++;
    if (typeof fn === 'function') {
      timerCallbacks.set(id, { fn, args, repeat: true });
      __e2a.scheduleTimer(id, Math.max(1, Number(ms) || 1), true);
    }
    return id;
  };
  globalThis.clearInterval = (id) => {
    timerCallbacks.delete(Number(id));
    __e2a.cancelTimer(Number(id) || 0);
  };

  globalThis.process = {
    platform: 'android',
    arch: 'arm64',
    type: 'browser',
    defaultApp: false,
    argv: ['electron'],
    execPath: '/system/bin/app_process64',
    version: 'v22.0.0-rust-boa',
    versions: {
      node: '22.0.0-boa',
      electron: '33.0.0-electron2apk',
      chrome: 'Android-WebView',
    },
    env: {
      HOME: osInfo.homedir,
      TMPDIR: osInfo.tmpdir,
      ELECTRON2APK_RUNTIME: 'rust-boa-es2023',
    },
    cwd: () => osInfo.appDir,
    chdir: () => {},
    resourcesPath: osInfo.appDir,
    on: () => globalThis.process,
    once: () => globalThis.process,
    off: () => globalThis.process,
    removeAllListeners: () => globalThis.process,
    nextTick: (fn, ...args) => Promise.resolve().then(() => fn(...args)),
  };

  // Real Uint8Array-backed Buffer implementation
  function bytesToBase64(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return __e2a.bytesToB64(u8);
  }
  function base64ToBytes(str) {
    return __e2a.b64ToBytes(String(str ?? ''));
  }
  function utf8Encode(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        const c2 = str.charCodeAt(++i);
        const cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }
  function utf8Decode(bytes) {
    let out = '';
    let i = 0;
    while (i < bytes.length) {
      const b0 = bytes[i++];
      if (b0 < 0x80) out += String.fromCharCode(b0);
      else if ((b0 & 0xe0) === 0xc0) {
        const b1 = bytes[i++] & 0x3f;
        out += String.fromCharCode(((b0 & 0x1f) << 6) | b1);
      } else if ((b0 & 0xf0) === 0xe0) {
        const b1 = bytes[i++] & 0x3f;
        const b2 = bytes[i++] & 0x3f;
        out += String.fromCharCode(((b0 & 0x0f) << 12) | (b1 << 6) | b2);
      } else {
        const b1 = bytes[i++] & 0x3f;
        const b2 = bytes[i++] & 0x3f;
        const b3 = bytes[i++] & 0x3f;
        const cp = (((b0 & 0x07) << 18) | (b1 << 12) | (b2 << 6) | b3) - 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      }
    }
    return out;
  }

  class E2ABuffer extends Uint8Array {
    static from(val, enc = 'utf8') {
      if (val instanceof Uint8Array) {
        const copy = new E2ABuffer(val.byteLength);
        copy.set(val);
        return copy;
      }
      if (Array.isArray(val)) return new E2ABuffer(val);
      if (val instanceof ArrayBuffer) return new E2ABuffer(val.slice(0));
      const s = String(val ?? '');
      const e = String(enc || 'utf8').toLowerCase();
      if (e === 'hex') {
        const arr = new E2ABuffer(Math.floor(s.length / 2));
        for (let i = 0; i < arr.length; i++) arr[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16) || 0;
        return arr;
      }
      if (e === 'base64') {
        const u8 = base64ToBytes(s);
        return new E2ABuffer(u8.buffer, u8.byteOffset, u8.byteLength);
      }
      return new E2ABuffer(utf8Encode(s));
    }
    static alloc(n, fill = 0) {
      const b = new E2ABuffer(Number(n) || 0);
      if (fill !== undefined && fill !== 0) {
        if (typeof fill === 'number') b.fill(fill & 0xff);
        else {
          const pat = E2ABuffer.from(fill);
          if (pat.length > 0) {
            for (let i = 0; i < b.length; i++) b[i] = pat[i % pat.length];
          }
        }
      }
      return b;
    }
    static isBuffer(x) { return x instanceof E2ABuffer || x instanceof Uint8Array; }
    static concat(list) {
      let total = 0;
      for (const item of list) total += item.length;
      const out = new E2ABuffer(total);
      let off = 0;
      for (const item of list) {
        out.set(item, off);
        off += item.length;
      }
      return out;
    }
    equals(other) {
      if (!(other instanceof Uint8Array) || this.length !== other.length) return false;
      for (let i = 0; i < this.length; i++) {
        if (this[i] !== other[i]) return false;
      }
      return true;
    }
    toString(enc = 'utf8', start = 0, end = this.length) {
      const view = this.subarray(start, end);
      const e = String(enc || 'utf8').toLowerCase();
      if (e === 'hex') {
        let h = '';
        for (let i = 0; i < view.length; i++) h += view[i].toString(16).padStart(2, '0');
        return h;
      }
      if (e === 'base64') return bytesToBase64(view);
      return utf8Decode(view);
    }
    readUInt32LE(offset = 0) {
      return (this[offset] | (this[offset + 1] << 8) | (this[offset + 2] << 16) | (this[offset + 3] << 24)) >>> 0;
    }
    writeUInt32LE(value, offset = 0) {
      this[offset] = value & 0xff;
      this[offset + 1] = (value >>> 8) & 0xff;
      this[offset + 2] = (value >>> 16) & 0xff;
      this[offset + 3] = (value >>> 24) & 0xff;
      return offset + 4;
    }
  }
  globalThis.Buffer = E2ABuffer;

  if (typeof globalThis.TextDecoder === 'undefined') {
    globalThis.TextDecoder = class {
      decode(bytes) {
        return bytes instanceof Uint8Array ? utf8Decode(bytes) : '';
      }
    };
  }
  if (typeof globalThis.TextEncoder === 'undefined') {
    globalThis.TextEncoder = class {
      encode(str) {
        return utf8Encode(String(str ?? ''));
      }
    };
  }

  function pathRoot(s) {
    if (osInfo.windowsHost) {
      const winRoot = s.match(/^(?:[A-Za-z]:\/|\/\/[^/]+\/[^/]+(?:\/|$))/);
      if (winRoot) return winRoot[0].replace(/\/?$/, '/');
    }
    return s.startsWith('/') ? '/' : '';
  }

  const pathMod = {
    sep: '/',
    delimiter: ':',
    join: (...parts) => {
      const cleaned = [];
      let root = '';
      for (const part of parts) {
        if (part === undefined || part === null) continue;
        let s = String(part);
        if (!s) continue;
        if (!root && cleaned.length === 0) {
          root = pathRoot(s);
          s = s.slice(root.length);
        }
        for (const seg of s.split('/')) {
          if (!seg || seg === '.') continue;
          if (seg === '..') {
            if (cleaned.length > 0 && cleaned[cleaned.length - 1] !== '..') cleaned.pop();
            else if (!root) cleaned.push('..');
          } else {
            cleaned.push(seg);
          }
        }
      }
      return root + cleaned.join('/') || '.';
    },
    resolve: (...parts) => {
      let acc = osInfo.appDir;
      for (const p of parts) {
        if (!p) continue;
        const s = String(p);
        acc = pathMod.isAbsolute(s) ? pathMod.join(s) : pathMod.join(acc, s);
      }
      return acc;
    },
    dirname: (p) => {
      const s = String(p);
      const root = pathRoot(s);
      if (root.length >= s.length && root) return root;
      const trimmed = s.length > 1 && s.endsWith('/') ? s.slice(0, -1) : s;
      const idx = trimmed.lastIndexOf('/');
      if (idx < 0) return '.';
      if (idx < root.length) return root;
      return trimmed.slice(0, idx);
    },
    basename: (p, ext) => {
      const s = String(p);
      const trimmed = s.length > 1 && s.endsWith('/') ? s.slice(0, -1) : s;
      const base = trimmed.slice(trimmed.lastIndexOf('/') + 1);
      return ext && base.endsWith(ext) && base.length > ext.length ? base.slice(0, base.length - ext.length) : base;
    },
    extname: (p) => {
      const base = pathMod.basename(p);
      const idx = base.lastIndexOf('.');
      return idx > 0 ? base.slice(idx) : '';
    },
    normalize: (p) => pathMod.join(String(p)),
    isAbsolute: (p) => Boolean(pathRoot(String(p))),
    win32: { normalize: (p) => String(p) },
    posix: null,
  };
  pathMod.posix = pathMod;

  function makeStats(raw) {
    return {
      size: raw.size,
      mtimeMs: raw.mtimeMs,
      ctimeMs: raw.ctimeMs,
      atimeMs: raw.atimeMs,
      birthtimeMs: raw.birthtimeMs,
      isFile: () => Boolean(raw.isFile),
      isDirectory: () => Boolean(raw.isDirectory),
      isSymbolicLink: () => Boolean(raw.isSymbolicLink),
    };
  }

  function writeTarget(filePath, data, opt) {
    const enc = typeof opt === 'string' ? opt : (opt && opt.encoding ? String(opt.encoding).toLowerCase() : null);
    if (data instanceof Uint8Array) {
      __e2a.writeFileBytes(String(filePath), data);
      return;
    }
    if (enc === 'base64') {
      __e2a.writeFileBytes(String(filePath), base64ToBytes(String(data ?? '')));
      return;
    }
    if (enc === 'hex') {
      __e2a.writeFileBytes(String(filePath), E2ABuffer.from(String(data ?? ''), 'hex'));
      return;
    }
    __e2a.writeFile(String(filePath), String(data ?? ''));
  }

  function decodeAfterRead(p, opt) {
    const enc = typeof opt === 'string' ? opt : (opt && opt.encoding ? String(opt.encoding).toLowerCase() : null);
    if (enc === 'utf8' || enc === 'utf-8') {
      return __e2a.readFile(String(p));
    }
    const u8 = __e2a.readFileBytes(String(p));
    const buf = new E2ABuffer(u8.buffer, u8.byteOffset, u8.byteLength);
    if (!enc) return buf;
    return buf.toString(enc);
  }

  let nextFd = 10;
  class E2AFileHandle {
    constructor(filePath) {
      this.fd = nextFd++;
      this._path = String(filePath);
    }
    async readFile(opt) {
      try {
        return decodeAfterRead(this._path, opt);
      } catch (e) { throw wrapHostError(e); }
    }
    async writeFile(data, opt) {
      try {
        writeTarget(this._path, data, opt);
      } catch (e) { throw wrapHostError(e); }
    }
    async sync() {}
    async datasync() {}
    async stat() {
      try { return makeStats(JSON.parse(__e2a.stat(this._path))); }
      catch (e) { throw wrapHostError(e); }
    }
    async close() {}
  }

  const fsPromises = {
    readFile: async (pOrHandle, opt) => {
      try {
        if (pOrHandle && typeof pOrHandle === 'object' && pOrHandle._path) {
          return await pOrHandle.readFile(opt);
        }
        return decodeAfterRead(String(pOrHandle), opt);
      } catch (e) { throw wrapHostError(e); }
    },
    writeFile: async (pOrHandle, data, opt) => {
      try {
        if (pOrHandle && typeof pOrHandle === 'object' && pOrHandle._path) {
          return await pOrHandle.writeFile(data, opt);
        }
        writeTarget(String(pOrHandle), data, opt);
      } catch (e) { throw wrapHostError(e); }
    },
    appendFile: async (p, data) => {
      try { return __e2a.appendFile(String(p), String(data)); }
      catch (e) { throw wrapHostError(e); }
    },
    readdir: async (p) => {
      try { return JSON.parse(__e2a.readdir(String(p))); }
      catch (e) { throw wrapHostError(e); }
    },
    mkdir: async (p, options) => {
      try { return __e2a.mkdir(String(p), Boolean(options && options.recursive)); }
      catch (e) { throw wrapHostError(e); }
    },
    unlink: async (p) => {
      try { return __e2a.unlink(String(p)); }
      catch (e) { throw wrapHostError(e); }
    },
    rename: async (a, b) => {
      try { return __e2a.rename(String(a), String(b)); }
      catch (e) { throw wrapHostError(e); }
    },
    copyFile: async (a, b) => {
      try { return __e2a.copyFile(String(a), String(b)); }
      catch (e) { throw wrapHostError(e); }
    },
    stat: async (p) => {
      try { return makeStats(JSON.parse(__e2a.stat(String(p)))); }
      catch (e) { throw wrapHostError(e); }
    },
    lstat: async (p) => {
      try { return makeStats(JSON.parse(__e2a.stat(String(p)))); }
      catch (e) { throw wrapHostError(e); }
    },
    realpath: async (p) => {
      try { return __e2a.realpath(String(p)); }
      catch (e) { throw wrapHostError(e); }
    },
    access: async (p) => {
      try { __e2a.access(String(p)); }
      catch (e) { throw wrapHostError(e); }
    },
    open: async (p, _flags) => new E2AFileHandle(String(p)),
  };

  const realpathSync = (p) => {
    try { return __e2a.realpath(String(p)); }
    catch (e) { throw wrapHostError(e); }
  };
  realpathSync.native = realpathSync;

  const fsMod = {
    constants: {
      O_NOFOLLOW: 131072,
      O_RDONLY: 0,
      O_WRONLY: 1,
      O_RDWR: 2,
      O_CREAT: 64,
      O_EXCL: 128,
      O_TRUNC: 512,
      O_APPEND: 1024,
      O_SYNC: 1052672,
      F_OK: 0,
      R_OK: 4,
      W_OK: 2,
      X_OK: 1,
    },
    readFileSync: (p, opt) => {
      try { return decodeAfterRead(String(p), opt); }
      catch (e) { throw wrapHostError(e); }
    },
    writeFileSync: (p, data, opt) => {
      try {
        writeTarget(String(p), data, opt);
      } catch (e) { throw wrapHostError(e); }
    },
    appendFileSync: (p, data) => {
      try { return __e2a.appendFile(String(p), String(data)); }
      catch (e) { throw wrapHostError(e); }
    },
    existsSync: (p) => __e2a.exists(String(p)),
    readdirSync: (p) => {
      try { return JSON.parse(__e2a.readdir(String(p))); }
      catch (e) { throw wrapHostError(e); }
    },
    mkdirSync: (p, options) => {
      try { return __e2a.mkdir(String(p), Boolean(options && options.recursive)); }
      catch (e) { throw wrapHostError(e); }
    },
    unlinkSync: (p) => {
      try { return __e2a.unlink(String(p)); }
      catch (e) { throw wrapHostError(e); }
    },
    unlink: (p, cb) => {
      Promise.resolve().then(() => {
        try { __e2a.unlink(String(p)); if (cb) cb(null); }
        catch (e) { if (cb) cb(wrapHostError(e)); }
      });
    },
    rmSync: (p, opts) => {
      try { return __e2a.unlink(String(p)); }
      catch (e) {
        if (opts && opts.force && e && e.message && e.message.startsWith('ENOENT')) return;
        throw wrapHostError(e);
      }
    },
    renameSync: (a, b) => {
      try { return __e2a.rename(String(a), String(b)); }
      catch (e) { throw wrapHostError(e); }
    },
    copyFileSync: (a, b) => {
      try { return __e2a.copyFile(String(a), String(b)); }
      catch (e) { throw wrapHostError(e); }
    },
    statSync: (p) => {
      try { return makeStats(JSON.parse(__e2a.stat(String(p)))); }
      catch (e) { throw wrapHostError(e); }
    },
    lstatSync: (p) => {
      try { return makeStats(JSON.parse(__e2a.stat(String(p)))); }
      catch (e) { throw wrapHostError(e); }
    },
    accessSync: (p) => {
      try { __e2a.access(String(p)); }
      catch (e) { throw wrapHostError(e); }
    },
    realpathSync,
    watchFile: () => {},
    unwatchFile: () => {},
    watch: () => ({ close: () => {}, on: () => {} }),
    promises: fsPromises,
  };

  const osMod = {
    platform: () => 'android',
    arch: () => 'arm64',
    release: () => osInfo.release,
    type: () => 'Linux',
    totalmem: () => osInfo.totalmem,
    freemem: () => osInfo.freemem,
    cpus: () => Array.from({ length: osInfo.cpus || 8 }, (_, i) => ({ model: 'ARMv8 Cortex Core #' + i, speed: 2400 })),
    homedir: () => osInfo.homedir,
    tmpdir: () => osInfo.tmpdir,
    EOL: '\n',
  };

  const cryptoMod = {
    randomUUID: () => __e2a.randomUuid(),
    createHash: (_alg) => {
      const chunks = [];
      return {
        update(chunk, encoding) {
          chunks.push(chunk instanceof Uint8Array ? chunk : E2ABuffer.from(String(chunk), encoding));
          return this;
        },
        digest(_enc) {
          return __e2a.sha256Typed(chunks.length === 1 ? chunks[0] : E2ABuffer.concat(chunks));
        },
      };
    },
  };

  const urlMod = {
    fileURLToPath: (u) => {
      const s = typeof u === 'string' ? u : (u && u.href ? String(u.href) : String(u));
      const path = decodeURIComponent(s.replace(/^file:\/\//, ''));
      if (osInfo.windowsHost && /^[/]?[A-Za-z]:\//.test(path)) return path.replace(/^\//, '');
      if (osInfo.windowsHost && /^file:\/\/[^/]/.test(s)) return '//' + path;
      return path;
    },
    pathToFileURL: (p) => {
      const path = pathMod.resolve(String(p));
      const prefix = osInfo.windowsHost && path.startsWith('//') ? 'file:' :
        path.startsWith('/') ? 'file://' : 'file:///';
      const href = prefix + encodeURI(path);
      return { href, toString: () => href };
    },
    format: (obj) => {
      if (typeof obj === 'string') return obj;
      const proto = obj.protocol ? (String(obj.protocol).endsWith(':') ? String(obj.protocol) : String(obj.protocol) + ':') : '';
      const slashes = (obj.slashes && proto) ? '//' : '';
      const host = obj.host || obj.hostname || '';
      let p = String(obj.pathname || '');
      if (slashes && !host && p && !p.startsWith('/')) p = '/' + p;
      let q = '';
      if (obj.query && typeof obj.query === 'object') {
        const parts = Object.entries(obj.query).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
        if (parts.length) q = '?' + parts.join('&');
      } else if (obj.search) {
        q = String(obj.search);
      }
      return proto + slashes + host + p + q;
    },
    parse: (s) => ({ href: String(s), pathname: String(s).split('?')[0] }),
  };

  const utilMod = {
    promisify: (fn) => (...args) => new Promise((resolve, reject) => {
      fn(...args, (err, res) => (err ? reject(err) : resolve(res)));
    }),
    inherits: (ctor, superCtor) => {
      Object.setPrototypeOf(ctor.prototype, superCtor.prototype);
    },
    format: (...args) => args.map(String).join(' '),
    inspect: (v) => { try { return JSON.stringify(v); } catch (_) { return String(v); } },
  };

  function runZlib(mode, data) {
    const bytes = data instanceof Uint8Array ? data : E2ABuffer.from(String(data ?? ''), 'utf8');
    const b64In = bytesToBase64(bytes);
    const b64Out = __e2a.zlibTransform(mode, b64In);
    return E2ABuffer.from(b64Out, 'base64');
  }

  const zlibMod = {
    gzipSync: (d) => runZlib('gzip', d),
    gunzipSync: (d) => runZlib('gunzip', d),
    deflateSync: (d) => runZlib('deflate', d),
    inflateSync: (d) => runZlib('inflate', d),
    deflateRawSync: (d) => runZlib('deflateRaw', d),
    inflateRawSync: (d) => runZlib('inflateRaw', d),
  };

  const childProcessMod = {
    spawn: () => {
      const ee = new EventEmitter();
      ee.stdout = new EventEmitter();
      ee.stderr = new EventEmitter();
      ee.kill = () => {};
      Promise.resolve().then(() => ee.emit('close', 0));
      return ee;
    },
    execFile: (_f, _a, cb) => {
      if (typeof cb === 'function') cb(null, '', '');
    },
  };

  // Native Android Kernel PTY (`require('node-pty')`)
  const ptyCallbacks = new Map();
  globalThis.__e2aPtyData = (id, data) => {
    const entry = ptyCallbacks.get(id);
    if (entry) {
      for (const fn of entry.onData) fn(data);
    }
  };
  globalThis.__e2aPtyExit = (id, exitCode) => {
    const entry = ptyCallbacks.get(id);
    if (entry) {
      for (const fn of entry.onExit) fn({ exitCode, signal: 0 });
      ptyCallbacks.delete(id);
    }
  };
  const nodePtyMod = {
    spawn: (file = '/system/bin/sh', args = [], opts = {}) => {
      const cols = Number(opts.cols || 80);
      const rows = Number(opts.rows || 24);
      const cwd = String(opts.cwd || osInfo.homedir);
      const info = JSON.parse(__e2a.ptySpawn(String(file), JSON.stringify(args || []), cwd, cols, rows));
      const id = info.id;
      const entry = { onData: [], onExit: [] };
      ptyCallbacks.set(id, entry);
      return {
        pid: info.pid,
        cols,
        rows,
        process: String(file),
        write: (data) => __e2a.ptyWrite(id, String(data)),
        resize: (c, r) => __e2a.ptyResize(id, Number(c), Number(r)),
        kill: () => __e2a.ptyKill(id),
        onData: (fn) => {
          entry.onData.push(fn);
          return { dispose: () => { const i = entry.onData.indexOf(fn); if (i >= 0) entry.onData.splice(i, 1); } };
        },
        onExit: (fn) => {
          entry.onExit.push(fn);
          return { dispose: () => { const i = entry.onExit.indexOf(fn); if (i >= 0) entry.onExit.splice(i, 1); } };
        },
      };
    },
  };

  // Native Android SQLiteDatabase adapter (`better-sqlite3` + `node:sqlite`)
  class NativeSqliteDatabase {
    constructor(dbPath = ':memory:') {
      const target = dbPath === ':memory:' ? ':memory:' : pathMod.resolve(osInfo.userData, String(dbPath));
      this._id = __e2a.sqliteOpen(target);
      this._open = true;
    }
    exec(sql) {
      __e2a.sqliteExec(this._id, String(sql));
      return this;
    }
    prepare(sql) {
      const id = this._id;
      const q = String(sql);
      return {
        run: (...params) => {
          const r = JSON.parse(__e2a.sqliteRun(id, q, JSON.stringify(params)));
          if (!r.ok) throw new Error(r.error || 'sqlite run error');
          return { changes: r.changes || 0, lastInsertRowid: r.lastInsertRowid || 0 };
        },
        all: (...params) => {
          const r = JSON.parse(__e2a.sqliteQuery(id, q, JSON.stringify(params)));
          if (!r.ok) throw new Error(r.error || 'sqlite query error');
          return r.rows || [];
        },
        get: (...params) => {
          const r = JSON.parse(__e2a.sqliteQuery(id, q, JSON.stringify(params)));
          if (!r.ok) throw new Error(r.error || 'sqlite get error');
          return (r.rows && r.rows[0]) || undefined;
        },
      };
    }
    close() {
      if (this._open) {
        __e2a.sqliteClose(this._id);
        this._open = false;
      }
    }
  }

  const keytarMod = {
    setPassword: async (service, account, password) =>
      __e2a.keytarSet(String(service), String(account), String(password)),
    getPassword: async (service, account) =>
      __e2a.keytarGet(String(service), String(account)),
    deletePassword: async (service, account) =>
      __e2a.keytarDelete(String(service), String(account)),
    getSecurityLevel: () => __e2a.keytarSecurityLevel(),
  };

  // Common Electron ecosystem shims
  class ElectronStore {
    constructor(opts = {}) {
      const name = (opts && opts.name) || 'config';
      this._path = pathMod.join(osInfo.userData, name + '.json');
      this._data = {};
      try {
        if (__e2a.exists(this._path)) {
          this._data = JSON.parse(__e2a.readFile(this._path));
        }
      } catch (_) {}
    }
    _flush() {
      try { __e2a.writeFile(this._path, JSON.stringify(this._data)); } catch (_) {}
    }
    get(key, defVal) {
      return Object.prototype.hasOwnProperty.call(this._data, key) ? this._data[key] : defVal;
    }
    set(key, val) {
      if (typeof key === 'object' && key !== null) Object.assign(this._data, key);
      else this._data[String(key)] = val;
      this._flush();
    }
    has(key) { return Object.prototype.hasOwnProperty.call(this._data, key); }
    delete(key) { delete this._data[String(key)]; this._flush(); }
    get size() { return Object.keys(this._data).length; }
    get store() { return this._data; }
  }

  const electronLog = {
    info: (...a) => console.log(...a),
    warn: (...a) => console.warn(...a),
    error: (...a) => console.error(...a),
    debug: (...a) => console.log(...a),
    transports: { file: { level: 'info' }, console: { level: 'info' } },
  };

  const autoUpdater = new EventEmitter();
  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = false;
  autoUpdater.logger = electronLog;
  autoUpdater.checkForUpdates = async () => null;
  autoUpdater.downloadUpdate = async () => null;
  autoUpdater.quitAndInstall = () => {};

  const appListeners = new Map();
  const ipcHandlers = new Map();
  const ipcListeners = new Map();
  let customAppName = osInfo.appName;
  let windowCfg = {
    title: osInfo.appName,
    width: 1200,
    height: 800,
    backgroundColor: '#0b0e14',
    entryHtml: '',
    preloadScript: '',
  };

  const app = {
    isPackaged: true,
    get name() { return customAppName; },
    set name(v) { customAppName = String(v); },
    getName: () => customAppName,
    setName: (v) => { customAppName = String(v); },
    setAppUserModelId: () => {},
    getVersion: () => osInfo.appVersion,
    getLocale: () => 'en-US',
    getPath: (name) => {
      if (name === 'userData' || name === 'appData') return osInfo.userData;
      if (name === 'temp') return osInfo.tmpdir;
      if (name === 'documents') return osInfo.documents;
      return osInfo.homedir;
    },
    isReady: () => true,
    requestSingleInstanceLock: () => true,
    hasSingleInstanceLock: () => true,
    releaseSingleInstanceLock: () => {},
    getSystemLocale: () => 'en-US',
    getLocaleCountryCode: () => 'US',
    isEmojiPanelSupported: () => false,
    setLoginItemSettings: () => {},
    getLoginItemSettings: () => ({ openAtLogin: false }),
    focus: () => {},
    hide: () => {},
    disableHardwareAcceleration: () => {},
    enableSandbox: () => {},
    commandLine: {
      _switches: new Map(),
      appendSwitch: (k, v) => app.commandLine._switches.set(String(k), v === undefined ? '' : String(v)),
      hasSwitch: (k) => app.commandLine._switches.has(String(k)),
      getSwitchValue: (k) => app.commandLine._switches.get(String(k)) || '',
      removeSwitch: (k) => app.commandLine._switches.delete(String(k)),
    },
    on: (ev, fn) => {
      if (!appListeners.has(ev)) appListeners.set(ev, []);
      appListeners.get(ev).push(fn);
      if (ev === 'ready') Promise.resolve().then(() => fn()).catch((err) => console.error('app ready error:', err && (err.stack || err)));
    },
    once: (ev, fn) => app.on(ev, fn),
    whenReady: () => ({
      then: (fn, rej) =>
        Promise.resolve()
          .then(fn)
          .catch((err) => {
            console.error('app.whenReady error:', err && (err.stack || err));
            if (rej) return rej(err);
          }),
    }),
    getAppPath: () => osInfo.appDir,
    setAsDefaultProtocolClient: () => true,
    isDefaultProtocolClient: () => false,
    quit: () => {},
    exit: () => {},
  };

  const windows = [];
  class BrowserWindow extends EventEmitter {
    constructor(opts = {}) {
      super();
      if (opts.title) windowCfg.title = String(opts.title);
      if (opts.width) windowCfg.width = Number(opts.width);
      if (opts.height) windowCfg.height = Number(opts.height);
      if (opts.backgroundColor) windowCfg.backgroundColor = String(opts.backgroundColor);
      if (opts.webPreferences && opts.webPreferences.preload) {
        windowCfg.preloadScript = String(opts.webPreferences.preload);
      }
      __e2a.setWindowConfig(JSON.stringify(windowCfg));
      windows.push(this);

      const wc = new EventEmitter();
      wc.send = (channel, ...args) => {
        __e2a.pushRendererEvent(String(channel), JSON.stringify(args));
      };
      wc.openDevTools = () => {};
      wc.pasteAndMatchStyle = () => {};
      wc.setVisualZoomLevelLimits = () => {};
      wc.isDestroyed = () => false;
      wc.setWindowOpenHandler = () => {};
      wc.executeJavaScript = async () => null;
      wc.setZoomFactor = () => {};
      wc.getZoomFactor = () => 1;
      wc.reload = () => {};
      wc.canGoBack = () => false;
      wc.canGoForward = () => false;
      wc.session = electronMod.session.defaultSession;
      this.webContents = wc;
    }
    loadFile(filePath) {
      windowCfg.entryHtml = String(filePath);
      __e2a.setWindowConfig(JSON.stringify(windowCfg));
      setTimeout(() => {
        this.emit('ready-to-show');
        this.webContents.emit('did-finish-load');
      }, 0);
      return Promise.resolve();
    }
    loadURL(u) {
      let s = String(u);
      if (s.startsWith('file://')) {
        let raw = s.slice('file://'.length);
        try { raw = decodeURI(raw); } catch (_) {}
        const prefix = String(osInfo.appDir || '').replace(/\/+$/, '') + '/';
        if (prefix.length > 1 && raw.startsWith(prefix)) {
          raw = raw.slice(prefix.length);
        } else if (raw.startsWith('/')) {
          raw = raw.slice(1);
        }
        s = raw;
      }
      windowCfg.entryHtml = s;
      __e2a.setWindowConfig(JSON.stringify(windowCfg));
      setTimeout(() => {
        this.emit('ready-to-show');
        this.webContents.emit('did-finish-load');
      }, 0);
      return Promise.resolve();
    }
    show() {}
    hide() {}
    focus() {}
    blur() {}
    center() {}
    minimize() {}
    restore() {}
    maximize() {}
    unmaximize() {}
    isMaximized() { return false; }
    isMinimized() { return false; }
    isVisible() { return true; }
    setFullScreen() {}
    isFullScreen() { return false; }
    getSize() { return [windowCfg.width, windowCfg.height]; }
    setSize(w, h) { windowCfg.width = Number(w) || 1200; windowCfg.height = Number(h) || 800; }
    getBounds() { return { x: 0, y: 0, width: windowCfg.width, height: windowCfg.height }; }
    setBounds() {}
    setMinimumSize() {}
    setMaximumSize() {}
    setResizable() {}
    setTitle(t) { windowCfg.title = String(t); __e2a.setWindowConfig(JSON.stringify(windowCfg)); }
    getPosition() { return [0, 0]; }
    setMenuBarVisibility() {}
    setMenu() {}
    removeMenu() {}
    isDestroyed() { return false; }
    static getAllWindows() { return windows; }
    static getFocusedWindow() { return windows[0] || null; }
    static fromWebContents() { return windows[0] || null; }
  }

  const ipcMain = {
    handle: (channel, fn) => {
      ipcHandlers.set(String(channel), fn);
    },
    handleOnce: (channel, fn) => {
      ipcHandlers.set(String(channel), (...args) => {
        ipcHandlers.delete(String(channel));
        return fn(...args);
      });
    },
    removeHandler: (channel) => ipcHandlers.delete(String(channel)),
    on: (channel, fn) => {
      const ch = String(channel);
      if (!ipcListeners.has(ch)) ipcListeners.set(ch, []);
      ipcListeners.get(ch).push(fn);
    },
    once: (channel, fn) => {
      const ch = String(channel);
      const wrap = (...a) => {
        const list = ipcListeners.get(ch);
        if (list) {
          const i = list.indexOf(wrap);
          if (i >= 0) list.splice(i, 1);
        }
        fn(...a);
      };
      ipcMain.on(ch, wrap);
    },
    removeListener: (channel, fn) => {
      const list = ipcListeners.get(String(channel));
      if (!list) return;
      const i = list.indexOf(fn);
      if (i >= 0) list.splice(i, 1);
    },
    removeAllListeners: (channel) => {
      if (channel === undefined) ipcListeners.clear();
      else ipcListeners.delete(String(channel));
    },
  };

  const makeSenderFrame = () => {
    const raw = String(windowCfg.entryHtml || '');
    const u = raw.startsWith('file://') ? raw : ('file://' + pathMod.resolve(osInfo.appDir, raw));
    return { url: u };
  };

  const makeEventObj = () => {
    const sender = (windows[0] && windows[0].webContents) || {
      send: (ch, ...a) => __e2a.pushRendererEvent(String(ch), JSON.stringify(a)),
    };
    return {
      sender,
      reply: (ch, ...a) => sender.send(ch, ...a),
      senderFrame: makeSenderFrame(),
    };
  };

  function parseDialogArgs(winOrOpts, maybeOpts) {
    if (maybeOpts !== undefined) return maybeOpts || {};
    if (winOrOpts && typeof winOrOpts === 'object' && typeof winOrOpts.loadURL !== 'function') {
      return winOrOpts;
    }
    return {};
  }

  const touchFlags = osInfo.touch || {};
  let applicationMenu = null;
  let activeTouchMenu = null;
  let nextMenuId = 1;
  const menuCallbacks = new Map();
  const shortcuts = new Map();

  function menuItems(template, prefix = 'item-', depth = 0) {
    if (!Array.isArray(template) || depth > 12) return [];
    return template.slice(0, 100).map((entry, index) => {
      const item = entry || {};
      const id = prefix + index;
      const enabled = item.enabled !== false;
      const submenu = menuItems(item.submenu, id + '-', depth + 1);
      const accelerator = item.accelerator ? __e2a.accelerator(String(item.accelerator)) : null;
      const clickable = enabled && typeof item.click === 'function';
      if (clickable) menuCallbacks.set(id, () => item.click(item, windows[0], {}));
      return {id, originalId: item.id == null ? null : String(item.id),
        label: String(item.label || item.role || '').slice(0, 256),
        role: item.role == null ? null : String(item.role), enabled, accelerator,
        type: String(item.type || (submenu.length ? 'submenu' : 'normal')),
        checked: Boolean(item.checked), clickable, submenu};
    });
  }

  function publishTouchMenu(menu, popup) {
    if (!(touchFlags.menus || touchFlags.shortcuts)) return;
    activeTouchMenu = menu;
    menuCallbacks.clear();
    const prefix = 'item-' + nextMenuId++ + '-';
    const items = menuItems(menu && menu.items, prefix);
    const keys = [...shortcuts].map(([accelerator, callback], index) => {
      const id = prefix + 'shortcut-' + index;
      menuCallbacks.set(id, callback);
      return {id, accelerator, clickable:true};
    });
    __e2a.pushRendererEvent('__e2a:touch-menu', JSON.stringify([items, keys, popup]));
  }

  const Menu = {
    buildFromTemplate: (items) => {
      const menu = {items, popup: () => publishTouchMenu(menu, true)};
      return menu;
    },
    setApplicationMenu: (menu) => {
      applicationMenu = menu;
      publishTouchMenu(menu, false);
    },
    getApplicationMenu: () => applicationMenu,
  };

  const globalShortcut = {
    register: (shortcut, callback) => {
      if (!touchFlags.shortcuts || typeof callback !== 'function') return false;
      const normalized = __e2a.accelerator(String(shortcut));
      if (!normalized || shortcuts.has(normalized)) return false;
      shortcuts.set(normalized, callback);
      publishTouchMenu(activeTouchMenu || applicationMenu, false);
      return true;
    },
    isRegistered: (shortcut) => shortcuts.has(__e2a.accelerator(String(shortcut))),
    unregister: (shortcut) => {
      shortcuts.delete(__e2a.accelerator(String(shortcut)));
      publishTouchMenu(activeTouchMenu || applicationMenu, false);
    },
    unregisterAll: () => {
      shortcuts.clear();
      publishTouchMenu(activeTouchMenu || applicationMenu, false);
    },
  };

  const electronMod = {
    app,
    BrowserWindow,
    ipcMain,
    clipboard: {
      readText: () => __e2a.clipboardRead(),
      writeText: (t) => __e2a.clipboardWrite(String(t)),
    },
    ClipboardItem: function (d) { return d; },
    shell: {
      openExternal: async (u) => {
        const raw = String(u ?? '').trim();
        const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
        if (!schemeMatch) {
          throw wrapHostError('EINVAL: Invalid external URL');
        }
        const scheme = schemeMatch[1].toLowerCase() + ':';
        if (scheme !== 'https:' && scheme !== 'http:' && scheme !== 'mailto:') {
          throw wrapHostError('EACCES: Blocked unsafe external URI scheme ' + scheme);
        }
        if (scheme === 'https:' || scheme === 'http:') {
          const authorityMatch = raw.match(/^https?:\/\/([^/?#\s]+)(?:[/?#]|$)/i);
          if (!authorityMatch) {
            throw wrapHostError('EINVAL: Invalid HTTP/HTTPS authority');
          }
          const authority = authorityMatch[1];
          const host = authority.replace(/:\d+$/, '').toLowerCase();
          if (!host || authority.includes('@') || host === 'appassets.electron2apk.local') {
            throw wrapHostError('EACCES: Blocked unsafe external host');
          }
        } else if (!/^mailto:[^\s/?#@]+@[^\s/?#@]+/i.test(raw)) {
          throw wrapHostError('EINVAL: Invalid mailto address');
        }
        __e2a.pushRendererEvent('__e2a:openExternal', JSON.stringify([raw]));
      },
      openPath: async () => 'ENOSYS: shell.openPath is unsupported in Android sandbox',
      showItemInFolder: () => {},
    },
    dialog: {
      showMessageBox: async () => ({ response: 0 }),
      showOpenDialog: async (winOrOpts, maybeOpts) => {
        const opts = parseDialogArgs(winOrOpts, maybeOpts);
        return JSON.parse(__e2a.dialogOpen(JSON.stringify(opts)));
      },
      showSaveDialog: async (winOrOpts, maybeOpts) => {
        const opts = parseDialogArgs(winOrOpts, maybeOpts);
        return JSON.parse(__e2a.dialogSave(JSON.stringify(opts)));
      },
    },
    Menu,
    globalShortcut,
    Tray: function () { return { setToolTip: () => {}, setContextMenu: () => {}, on: () => {} }; },
    screen: {
      getPrimaryDisplay: () => ({ id: 1, bounds: { x: 0, y: 0, width: 1080, height: 2400 }, workArea: { x: 0, y: 0, width: 1080, height: 2400 }, scaleFactor: 2.5 }),
      getAllDisplays: () => [{ id: 1, bounds: { x: 0, y: 0, width: 1080, height: 2400 }, workArea: { x: 0, y: 0, width: 1080, height: 2400 }, scaleFactor: 2.5 }],
    },
    session: {
      defaultSession: {
        webRequest: {
          onHeadersReceived: () => {},
          onBeforeRequest: () => {},
        },
        setPermissionRequestHandler: () => {},
      },
    },
    protocol: {
      registerSchemesAsPrivileged: () => {},
      registerFileProtocol: () => true,
      registerStringProtocol: () => true,
      registerBufferProtocol: () => true,
      handle: () => {},
    },
    nativeImage: {
      createFromPath: () => ({ isEmpty: () => true, resize: function () { return this; } }),
      createFromDataURL: () => ({ isEmpty: () => true, resize: function () { return this; } }),
      createEmpty: () => ({ isEmpty: () => true, resize: function () { return this; } }),
    },
    powerMonitor: new EventEmitter(),
    autoUpdater,
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => E2ABuffer.from(String(s ?? ''), 'utf8'),
      decryptString: (b) => E2ABuffer.from(b).toString('utf8'),
    },
    nativeTheme: {
      shouldUseDarkColors: true,
      themeSource: 'dark',
      on: () => {},
    },
  };

  globalThis.__e2aInvoke = (reqId, channel, argsJson) => {
    const handler = ipcHandlers.get(String(channel));
    if (!handler) {
      __e2a.setIpcResult(reqId, false, 'No ipcMain.handle registered for channel: ' + channel);
      return;
    }
    let parsedArgs = [];
    try {
      parsedArgs = JSON.parse(argsJson || '[]');
      if (!Array.isArray(parsedArgs)) parsedArgs = [parsedArgs];
    } catch (_) {
      parsedArgs = [];
    }
    const event = makeEventObj();
    Promise.resolve()
      .then(() => handler(event, ...parsedArgs))
      .then((res) => __e2a.setIpcResult(reqId, true, JSON.stringify(res === undefined ? null : res)))
      .catch((err) => {
        const msg = String(err && (err.stack || err.message || err));
        console.error('IPC handler rejected');
        __e2a.setIpcResult(reqId, false, msg);
      });
  };

  globalThis.__e2aSend = (channel, argsJson) => {
    if (channel === '__e2a:did-finish-load') {
      if (windows[0] && windows[0].webContents) {
        windows[0].webContents.emit('did-finish-load');
      }
      if (activeTouchMenu || applicationMenu || shortcuts.size) {
        publishTouchMenu(activeTouchMenu || applicationMenu, false);
      }
      return;
    }
    if (channel === '__e2a:touch-select') {
      const id = JSON.parse(argsJson || '[]')[0];
      if (typeof id === 'string') {
        const handler = menuCallbacks.get(id);
        if (handler) handler();
      }
      return;
    }
    const list = [...(ipcListeners.get(String(channel)) || [])];
    let parsedArgs = [];
    try {
      parsedArgs = JSON.parse(argsJson || '[]');
    } catch (_) {}
    const event = makeEventObj();
    for (const fn of list) fn(event, ...parsedArgs);
  };

  globalThis.__e2aRuntimeTelemetry = () => JSON.parse(__e2a.telemetry());

  EventEmitter.EventEmitter = EventEmitter;
  EventEmitter.default = EventEmitter;

  const moduleCache = {
    electron: electronMod,
    fs: fsMod,
    'node:fs': fsMod,
    'fs/promises': fsPromises,
    'node:fs/promises': fsPromises,
    path: pathMod,
    'node:path': pathMod,
    os: osMod,
    'node:os': osMod,
    crypto: cryptoMod,
    'node:crypto': cryptoMod,
    events: EventEmitter,
    'node:events': EventEmitter,
    url: urlMod,
    'node:url': urlMod,
    util: utilMod,
    'node:util': utilMod,
    zlib: zlibMod,
    'node:zlib': zlibMod,
    buffer: { Buffer: E2ABuffer, constants: { MAX_STRING_LENGTH: 536870888 } },
    'node:buffer': { Buffer: E2ABuffer, constants: { MAX_STRING_LENGTH: 536870888 } },
    child_process: childProcessMod,
    'node:child_process': childProcessMod,
    'node-pty': nodePtyMod,
    'better-sqlite3': NativeSqliteDatabase,
    sqlite: { DatabaseSync: NativeSqliteDatabase },
    'node:sqlite': { DatabaseSync: NativeSqliteDatabase },
    keytar: keytarMod,
    'electron-store': ElectronStore,
    'electron-log': electronLog,
    'electron-updater': { autoUpdater },
    'electron-context-menu': () => {},
    crc: { crc32: () => 0 },
    '@cantoo/pdf-lib': { PDFDocument: { load: async () => ({}) }, PDFHexString: {}, PDFName: {} },
    process: globalThis.process,
    'node:process': globalThis.process,
    timers: { setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout, setInterval: globalThis.setInterval, clearInterval: globalThis.clearInterval },
    'node:timers': { setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout, setInterval: globalThis.setInterval, clearInterval: globalThis.clearInterval },
    'timers/promises': { setTimeout: (ms = 0, val) => new Promise((res) => globalThis.setTimeout(() => res(val), ms)) },
    'node:timers/promises': { setTimeout: (ms = 0, val) => new Promise((res) => globalThis.setTimeout(() => res(val), ms)) },
    assert: Object.assign((cond, msg) => { if (!cond) throw new Error(msg || 'AssertionError'); }, { ok: (cond, msg) => { if (!cond) throw new Error(msg || 'AssertionError'); } }),
    'node:assert': Object.assign((cond, msg) => { if (!cond) throw new Error(msg || 'AssertionError'); }, { ok: (cond, msg) => { if (!cond) throw new Error(msg || 'AssertionError'); } }),
    stream: { Stream: EventEmitter, Readable: EventEmitter, Writable: EventEmitter, Duplex: EventEmitter, Transform: EventEmitter, PassThrough: EventEmitter },
    'node:stream': { Stream: EventEmitter, Readable: EventEmitter, Writable: EventEmitter, Duplex: EventEmitter, Transform: EventEmitter, PassThrough: EventEmitter },
    querystring: { parse: (s) => Object.fromEntries(new URLSearchParams(String(s || ''))), stringify: (o) => new URLSearchParams(o || {}).toString() },
    'node:querystring': { parse: (s) => Object.fromEntries(new URLSearchParams(String(s || ''))), stringify: (o) => new URLSearchParams(o || {}).toString() },
    module: { createRequire: () => globalThis.require },
    'node:module': { createRequire: () => globalThis.require },
  };

  globalThis.__e2aLoadCjsFile = (absPath) => {
    const c = String(absPath);
    if (moduleCache[c]) return moduleCache[c];
    const raw = __e2a.readFile(c);
    if (c.endsWith('.json')) {
      const parsed = JSON.parse(raw);
      moduleCache[c] = parsed;
      return parsed;
    }
    const subMod = { exports: {} };
    moduleCache[c] = subMod.exports;
    const childDir = pathMod.dirname(c);
    const fn = new Function('exports', 'require', 'module', '__filename', '__dirname', raw);
    fn(subMod.exports, globalThis.__e2aMakeRequire(childDir), subMod, c, childDir);
    moduleCache[c] = subMod.exports;
    return subMod.exports;
  };

  // ---- Compatibility gap capture (feeds `electron2apk repair`) ----
  // Arguments are sanitized into bounded JSON so call signatures can be replayed by the
  // differential test harness: functions, bytes, non-finite numbers and class instances get
  // `$`-tagged placeholders, strings are truncated, and depth/width are capped.
  function __e2aSanitizeArg(v, depth) {
    if (v === null) return null;
    const t = typeof v;
    if (t === 'undefined') return { $undefined: true };
    if (t === 'string') return v.length > 512 ? v.slice(0, 512) : v;
    if (t === 'boolean') return v;
    if (t === 'number') return Number.isFinite(v) ? v : { $number: String(v) };
    if (t === 'bigint') return { $bigint: String(v) };
    if (t === 'symbol') return { $symbol: String(v.description || '') };
    if (t === 'function') return { $function: String(v.name || '') };
    if (v instanceof Uint8Array) {
      let hex = '';
      const n = Math.min(v.length, 256);
      for (let i = 0; i < n; i++) hex += (v[i] < 16 ? '0' : '') + v[i].toString(16);
      return { $bytes: hex };
    }
    if (depth >= 3) return { $object: (v.constructor && v.constructor.name) || 'Object' };
    if (Array.isArray(v)) return v.slice(0, 16).map((x) => __e2aSanitizeArg(x, depth + 1));
    const proto = Object.getPrototypeOf(v);
    const out = {};
    if (proto !== Object.prototype && proto !== null) {
      out.$object = (v.constructor && v.constructor.name) || 'Object';
    }
    let n = 0;
    for (const k of Object.keys(v)) {
      if (n++ >= 16) break;
      out[k] = __e2aSanitizeArg(v[k], depth + 1);
    }
    return out;
  }

  function __e2aRenderPath(segs) {
    let s = '';
    for (const seg of segs) {
      if (seg.t === 'get') s = s ? s + '.' + seg.k : seg.k;
      else if (seg.t === 'call') s = s + '()';
      else if (seg.t === 'new') s = 'new ' + s + '()';
    }
    return s;
  }

  function __e2aSafeArgs(args) {
    try {
      return __e2aSanitizeArg(Array.from(args), 0);
    } catch (_) {
      return [{ $unserializable: true }];
    }
  }

  function makeMissingModuleStub(modName, fromDir) {
    const from = fromDir ? String(fromDir) : undefined;
    const record = (symbol, kind, segs, args) => {
      const detail = { kind, path: segs, from };
      if (args !== undefined) detail.args = args;
      try {
        __e2a.recordCompatGap(modName, symbol, JSON.stringify(detail));
      } catch (_) {
        __e2a.recordCompatGap(modName, symbol);
      }
    };
    // One proxy per distinct access path keeps identity stable (`m.a === m.a`) and bounds
    // memory; call/construct results carry the first-seen arguments in their path.
    const stubs = new Map();
    const makeStub = (segs) => {
      const label = __e2aRenderPath(segs);
      if (stubs.has(label)) return stubs.get(label);
      const target = function () {};
      const handler = {
        get: function __e2aStubGet(_t, prop) {
          if (typeof prop === 'symbol') return stub;
          const key = String(prop);
          if (key === '__esModule') return false;
          if (key === 'then') return undefined;
          if (key === 'prototype') return target.prototype;
          const next = segs.concat([{ t: 'get', k: key }]);
          record(__e2aRenderPath(next), 'get', next);
          return makeStub(next);
        },
        apply: function __e2aStubApply(_t, _this, args) {
          const safe = __e2aSafeArgs(args);
          const next = segs.concat([{ t: 'call', args: safe }]);
          record(label + '()', 'call', segs, safe);
          return makeStub(next);
        },
        construct: function __e2aStubConstruct(_t, args) {
          const safe = __e2aSafeArgs(args);
          const next = segs.concat([{ t: 'new', args: safe }]);
          record('new ' + label + '()', 'construct', segs, safe);
          return makeStub(next);
        },
        ownKeys: function __e2aStubOwnKeys() {
          // `prototype` is non-configurable on the function target and must be reported.
          return ['prototype'];
        },
      };
      const stub = new Proxy(target, handler);
      stubs.set(label, stub);
      return stub;
    };
    record('<import>', 'import', []);
    return makeStub([]);
  }

  // ---- Approved compatibility adapters (e2a-adapters/manifest.json) ----
  // Adapters are CommonJS modules generated + differentially tested by `electron2apk repair`
  // and approved by the developer. They take precedence over node_modules resolution for
  // their exact specifier, but never over built-in runtime modules.
  const adapterDir = pathMod.join(osInfo.appDir, 'e2a-adapters');
  let adapterRegistry = {};
  try {
    const manifestPath = pathMod.join(adapterDir, 'manifest.json');
    if (__e2a.exists(manifestPath)) {
      const parsed = JSON.parse(__e2a.readFile(manifestPath));
      adapterRegistry = (parsed && parsed.adapters) || {};
    }
  } catch (err) {
    console.error('[e2a] failed reading adapter manifest:', String(err && (err.message || err)));
    adapterRegistry = {};
  }
  globalThis.__e2aAdaptersLoaded = [];

  function loadAdapter(key) {
    if (!Object.prototype.hasOwnProperty.call(adapterRegistry, key)) return undefined;
    const entry = adapterRegistry[key];
    const file = entry && typeof entry.file === 'string' ? entry.file : '';
    if (!file || file.includes('/') || file.includes('\\') || file.startsWith('.')) {
      console.error('[e2a] rejected adapter with unsafe file name for', key);
      return undefined;
    }
    const exportsVal = globalThis.__e2aLoadCjsFile(pathMod.join(adapterDir, file));
    moduleCache[key] = exportsVal;
    if (!globalThis.__e2aAdaptersLoaded.includes(key)) globalThis.__e2aAdaptersLoaded.push(key);
    return exportsVal;
  }
  globalThis.__e2aHasAdapter = (key) =>
    Object.prototype.hasOwnProperty.call(adapterRegistry, String(key));

  globalThis.__e2aMakeRequire = (baseDir) => {
    const localRequire = (id) => {
      const key = String(id);
      if (Object.prototype.hasOwnProperty.call(moduleCache, key)) return moduleCache[key];

      const isRel = key.startsWith('./') || key.startsWith('../') || pathMod.isAbsolute(key);
      if (!isRel) {
        const adapted = loadAdapter(key);
        if (adapted !== undefined) return adapted;
      }
      const resolved = isRel
        ? pathMod.resolve(baseDir || osInfo.appDir, key)
        : pathMod.join(osInfo.appDir, 'node_modules', key);

      // Node resolution order: exact file, extensions, package.json "main", index files.
      // Directories are never loaded as files (that surfaced as EISDIR instead of a missing module).
      const isFileAt = (c) => {
        try {
          const s = JSON.parse(__e2a.stat(c));
          return !!(s.isFile || s.isSymbolicLink);
        } catch (_) {
          return false;
        }
      };
      const candidates = [
        resolved,
        resolved + '.js',
        resolved + '.mjs',
        resolved + '.cjs',
        resolved + '.json',
      ];
      const pkgJson = pathMod.join(resolved, 'package.json');
      if (isFileAt(pkgJson)) {
        let main = null;
        try { main = JSON.parse(__e2a.readFile(pkgJson)).main; } catch (_) { main = null; }
        if (typeof main === 'string' && main.trim()) {
          const m = pathMod.join(resolved, main);
          candidates.push(m, m + '.js', m + '.json', pathMod.join(m, 'index.js'));
        }
      }
      candidates.push(pathMod.join(resolved, 'index.js'), pathMod.join(resolved, 'index.json'));

      for (const c of candidates) {
        if (isFileAt(c)) {
          return globalThis.__e2aLoadCjsFile(c);
        }
      }

      if (!isRel) {
        const stub = makeMissingModuleStub(key, baseDir);
        moduleCache[key] = stub;
        return stub;
      }

      throw new Error("Module not found in electron2apk Rust runtime: '" + key + "' (from " + baseDir + ")");
    };
    return localRequire;
  };

  globalThis.module = { exports: {} };
  globalThis.exports = globalThis.module.exports;
  globalThis.require = globalThis.__e2aMakeRequire(osInfo.appDir);
})();
"#;
