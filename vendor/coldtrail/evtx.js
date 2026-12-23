// Reads Windows event log files (.evtx) without any library. Gives events in the same shape as evtx_dump's JSON.
// The format is binary XML: each chunk holds templates, and each record is a template plus the values that fill it.

const utf16 = new TextDecoder("utf-16le"), hex2 = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
const hex = (b, a, n) => { let s = ""; for (let i = a; i < a + n; i++) s += hex2[b[i]]; return s; };

const CHUNK = 65536;
class Chunk {
  constructor(bytes, start) { this.b = bytes.subarray(start, start + CHUNK); this.v = new DataView(this.b.buffer, this.b.byteOffset, this.b.length); this.names = new Map(); this.templates = new Map(); }
  text(at, chars) { if (at + chars * 2 > this.b.length) throw new Error("Text runs past the chunk"); return utf16.decode(this.b.subarray(at, at + chars * 2)); }
  /** A name is stored once, and written in place the first time it's used. */
  name(p) {
    const at = this.v.getUint32(p.i, true); p.i += 4;
    if (at === p.i) p.i += 10 + this.v.getUint16(at + 6, true) * 2;
    let n = this.names.get(at); if (n === undefined) this.names.set(at, n = this.text(at + 8, this.v.getUint16(at + 6, true)));
    return n;
  }
  /** Reads tokens into a tree: elements {n, a, c}, strings, and slots {s} to fill from a record's values. */
  nodes(p, end, dep, depth = 0) {
    if (depth > 60) throw new Error("Nested too deeply");
    const out = [], v = this.v;
    while (p.i < end) {
      if (--this.budget < 0) throw new Error("Record is too complex to be real");
      const t = this.b[p.i++], k = t & 0xbf;
      if (k === 0x00) break;
      else if (k === 0x0f) p.i += 3;
      else if (k === 0x01) {
        if (dep) p.i += 2;
        p.i += 4; const el = { n: this.name(p), a: [], c: [] };
        if (t & 0x40) { const stop = p.i + 4 + v.getUint32(p.i, true); p.i += 4; while (p.i < stop && (this.b[p.i] & 0xbf) === 0x06) { p.i++; const name = this.name(p); el.a.push([name, this.value(p)]); } }
        const close = this.b[p.i++];
        if (close === 0x02) el.c = this.nodes(p, end, dep, depth + 1); else if (close !== 0x03) throw new Error(`Unexpected token ${close}`);
        out.push(el);
      } else if (k === 0x04) return out;
      else if (k === 0x0c) out.push(this.template(p, depth));
      else if (k === 0x0a) this.name(p);
      else if (k === 0x0b) p.i += 2 + v.getUint16(p.i, true) * 2;
      else { const at = --p.i; out.push(...this.value(p)); if (p.i === at) throw new Error(`Token ${k} out of place`); }
    }
    return out;
  }
  /** Text, references and slots, up to the next markup token. */
  value(p) {
    const out = [], v = this.v;
    for (;;) {
      if (--this.budget < 0) throw new Error("Record is too complex to be real");
      const k = this.b[p.i] & 0xbf;
      if (k === 0x05) { const n = v.getUint16(p.i + 2, true); out.push(this.text(p.i + 4, n)); p.i += 4 + n * 2; }
      else if (k === 0x07) { const n = v.getUint16(p.i + 1, true); out.push(this.text(p.i + 3, n)); p.i += 3 + n * 2; }
      else if (k === 0x08) { out.push(String.fromCharCode(v.getUint16(p.i + 1, true))); p.i += 3; }
      else if (k === 0x09) { p.i++; const n = this.name(p); out.push({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" }[n] ?? `&${n};`); }
      else if (k === 0x0d || k === 0x0e) { out.push({ s: v.getUint16(p.i + 1, true) }); p.i += 4; }
      else { if (!out.length && k > 0x0f) throw new Error(`Unknown token ${k}`); return out; }
    }
  }
  template(p, depth) {
    const v = this.v; p.i += 5; const at = v.getUint32(p.i, true); p.i += 4;
    let tree = this.templates.get(at); const size = v.getUint32(at + 20, true);
    if (!tree) this.templates.set(at, tree = this.nodes({ i: at + 24 }, at + 24 + size, true, depth + 1));
    if (at === p.i) p.i += 24 + size;
    const n = v.getUint32(p.i, true); p.i += 4; if (n > 8192) throw new Error("Too many values"); this.budget -= n;
    let q = p.i + n * 4; const vals = [];
    for (let i = 0; i < n; i++) { const len = v.getUint16(p.i + i * 4, true), type = this.b[p.i + i * 4 + 2]; if (q + len > this.b.length) throw new Error("Value runs past the chunk"); vals.push(len ? this.read(type, q, len, depth) : type === 1 ? "" : null); q += len; }
    p.i = q; return { tree, vals };
  }
  read(type, at, len, depth) {
    const v = this.v, b = this.b;
    if (type & 0x80) {
      const t = type & 0x7f; if (t === 1) { const a = this.text(at, len >> 1).split("\0"); if (a.at(-1) === "") a.pop(); return a; }
      const w = { 3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8 }[t]; if (!w) return hex(b, at, len).toUpperCase();
      return Array.from({ length: Math.floor(len / w) }, (_, i) => this.read(t, at + i * w, w, depth));
    }
    const big = n => n <= 9007199254740991n && n >= -9007199254740991n ? Number(n) : String(n);
    switch (type) {
      case 0x00: return null;
      case 0x01: return this.text(at, len >> 1).replace(/\0+$/, "");
      case 0x02: { let s = ""; for (let i = 0; i < len && b[at + i]; i++) s += String.fromCharCode(b[at + i]); return s; }
      case 0x03: return v.getInt8(at); case 0x04: return b[at]; case 0x05: return v.getInt16(at, true); case 0x06: return v.getUint16(at, true);
      case 0x07: return v.getInt32(at, true); case 0x08: return v.getUint32(at, true); case 0x09: return big(v.getBigInt64(at, true)); case 0x0a: return big(v.getBigUint64(at, true));
      case 0x0b: return v.getFloat32(at, true); case 0x0c: return v.getFloat64(at, true); case 0x0d: return v.getUint32(at, true) !== 0;
      case 0x0f: { const h = (o, n) => { let s = ""; for (let i = n - 1; i >= 0; i--) s += hex2[b[at + o + i]]; return s; }; return `${h(0, 4)}-${h(4, 2)}-${h(6, 2)}-${hex(b, at + 8, 2)}-${hex(b, at + 10, 6)}`.toUpperCase(); }
      case 0x10: case 0x14: case 0x15: return "0x" + (len === 8 ? v.getBigUint64(at, true) : v.getUint32(at, true)).toString(16);
      case 0x11: return filetime(v.getBigUint64(at, true));
      case 0x12: { const g = i => v.getUint16(at + i * 2, true), z = (n, w = 2) => String(n).padStart(w, "0"); return `${z(g(0), 4)}-${z(g(1))}-${z(g(3))}T${z(g(4))}:${z(g(5))}:${z(g(6))}.${z(g(7), 3)}Z`; }
      case 0x13: { let auth = 0; for (let i = 2; i < 8; i++) auth = auth * 256 + b[at + i]; let s = `S-${b[at]}-${auth}`; for (let i = 0; i < b[at + 1]; i++) s += "-" + v.getUint32(at + 8 + i * 4, true); return s; }
      case 0x21: return { nodes: this.nodes({ i: at }, at + len, false, depth + 1) };
      default: return hex(b, at, len).toUpperCase();
    }
  }
}
/** Windows time counts tenths of microseconds from 1601. */
function filetime(n) {
  const ms = Number(n / 10000n) - 11644473600000, d = new Date(ms); if (Number.isNaN(d.getTime())) return String(n);
  return d.toISOString().slice(0, 19) + "." + String(n % 10000000n).padStart(7, "0").replace(/0+$/, "").padEnd(1, "0") + "Z";
}

const scalar = parts => { const p = parts.filter(x => x !== null && x !== undefined); return p.length === 0 ? null : p.length === 1 ? p[0] : p.map(x => Array.isArray(x) ? x.join(", ") : x).join(""); };
/** Fill a tree with values. Returns [name, value] pairs and loose text. */
function fill(nodes, vals, kids, loose) {
  for (const x of nodes) {
    if (typeof x === "string") { loose.push(x); continue; }
    if (x.tree) { fill(x.tree, x.vals, kids, loose); continue; }
    if ("s" in x) { const v = vals?.[x.s]; if (v && v.nodes) fill(v.nodes, null, kids, loose); else if (v !== null && v !== undefined) loose.push(v); continue; }
    const k = [], t = [], attrs = {}; let some = false;
    for (const [n, parts] of x.a) { const v = scalar(parts.map(q => typeof q === "string" ? q : vals?.[q.s])); if (v !== null && v !== "") { attrs[n] = v; some = true; } }
    fill(x.c, vals, k, t);
    kids.push([x.n, attrs, some, k, scalar(t)]);
  }
}
function build(kids) {
  const o = {}, put = (k, v) => { if (!Object.hasOwn(o, k)) o[k] = v; else if (Array.isArray(o[k]) && o[k].many) o[k].push(v); else { o[k] = [o[k], v]; Object.defineProperty(o[k], "many", { value: true }); } };
  for (const [n, attrs, some, k, t] of kids) {
    if (n === "Data" && attrs.Name !== undefined && !k.length) { put(String(attrs.Name), t); continue; }
    const inner = k.length ? build(k) : null;
    if (inner) put(n, some ? { "#attributes": attrs, ...inner } : inner);
    else put(n, some ? t === null ? { "#attributes": attrs } : { "#attributes": attrs, "#text": t } : t);
  }
  return o;
}

export const isEvtx = b => b.length > 8 && String.fromCharCode(...b.subarray(0, 7)) === "ElfFile";

/** Yields batches of events, one per 64 KB chunk. A damaged record is counted, and the rest is still read. */
export function* readEvtx(bytes) {
  for (let start = 4096; start + 512 < bytes.length; start += CHUNK) {
    const events = []; let skipped = 0;
    if (String.fromCharCode(...bytes.subarray(start, start + 7)) !== "ElfChnk") continue;
    const c = new Chunk(bytes, start), end = Math.min(c.v.getUint32(48, true), c.b.length);
    for (let i = 512; i + 28 < end;) {
      if (c.v.getUint32(i, true) !== 0x2a2a) { skipped++; break; }
      const size = c.v.getUint32(i + 4, true); if (size < 28 || i + size > c.b.length) { skipped++; break; }
      c.budget = 200000;
      try { const kids = []; fill(c.nodes({ i: i + 24 }, i + size - 4, false), null, kids, []); if (!kids.length) throw new Error("Empty"); events.push(build(kids)); } catch { skipped++; }
      i += size;
    }
    yield { events, skipped };
  }
}
