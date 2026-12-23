// Compiles Sigma detections into fast tests. Supports the features the public rules use; anything else throws.
// Every test also answers a second question: could it ever match, given the fields a log really has?

const WORDS = Symbol("words");

/** Sigma wildcards: * and ? match, and a backslash before *, ? or \ makes it literal. */
export function pieces(s) {
  const out = [""]; let wild = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && i + 1 < s.length && "*?\\".includes(s[i + 1])) { out[out.length - 1] += s[++i]; continue; }
    if (c === "*" || c === "?") { out.push(c === "*" ? "*" : "?", ""); wild = true; continue; }
    out[out.length - 1] += c;
  }
  return { wild, parts: out, plain: wild ? null : out[0] };
}
const quote = s => s.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");

function text(mod, want) {
  const { wild, parts, plain } = pieces(String(want).toLowerCase());
  if (!wild) {
    if (mod === "contains") return v => v.includes(plain);
    if (mod === "startswith") return v => v.startsWith(plain);
    if (mod === "endswith") return v => v.endsWith(plain);
    return v => v === plain;
  }
  const body = parts.map((p, i) => i % 2 ? (p === "*" ? "[^]*" : "[^]") : quote(p)).join("");
  const re = new RegExp((mod === "contains" || mod === "endswith" ? "" : "^") + body + (mod === "contains" || mod === "startswith" ? "" : "$"));
  return v => re.test(v);
}

function regex(src, flags) {
  let f = flags, s = src;
  const m = /^\(\?([ims]+)\)/.exec(s); if (m) { f += m[1]; s = s.slice(m[0].length); }
  const bare = s.replace(/\\[^AZzhQE]/g, "_"); // escaped characters can't be what we're looking for
  if (/\(\?[ims-]+[):]|\(\?P?<(?![=!])|\(\?>|[*+?}]\+|\\[AZzhQE]|\[\[:/.test(bare)) throw new Error(`Regular expression not supported: ${src.slice(0, 60)}`);
  return new RegExp(s, [...new Set(f)].join(""));
}

const ip4 = s => { const p = s.split("."); if (p.length !== 4) return null; let n = 0n; for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return null; n = n << 8n | BigInt(x); } return n; };
function ip6(s) {
  s = s.split("%")[0]; const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) { const n = ip4(v4[2]); if (n === null) return null; s = `${v4[1]}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`; }
  const [a, b, c] = s.split("::"); if (c !== undefined) return null;
  const l = a ? a.split(":") : [], r = b ? b.split(":") : [], gap = 8 - l.length - r.length;
  if (b === undefined ? gap !== 0 : gap < 1) return null;
  let n = 0n; for (const h of [...l, ...Array(b === undefined ? 0 : gap).fill("0"), ...r]) { if (!/^[0-9a-f]{1,4}$/i.test(h)) return null; n = n << 16n | BigInt("0x" + h); }
  return n;
}
/** Parse an address. IPv4 written inside IPv6 counts as IPv4. */
const address = s => { s = s.trim(); if (!s.includes(":")) { const n = ip4(s); return n === null ? null : [4, n]; } const n = ip6(s); return n === null ? null : n >> 32n === 0xffffn ? [4, n & 0xffffffffn] : [6, n]; };
function cidr(want) {
  const [a, len] = String(want).split("/"), net = address(a);
  if (!net || !/^\d+$/.test(len || "")) throw new Error(`Bad network "${want}"`);
  const shift = BigInt((net[0] === 4 ? 32 : 128) - +len);
  return v => { const x = address(v); return !!x && x[0] === net[0] && x[1] >> shift === net[1] >> shift; };
}

const b64 = s => { const b = new TextEncoder().encode(s); let t = ""; for (const x of b) t += String.fromCharCode(x); return btoa(t); };
const offsets = s => { const n = new TextEncoder().encode(s).length; return [0, 1, 2].map(i => { const e = b64(" ".repeat(i) + s), cut = [0, 2, 3][i], tail = [undefined, -3, -2][(n + i) % 3]; return e.slice(cut, tail); }); };
const wide = s => [...s].map(c => c + "\0").join("");
const DASH = ["-", "/", "\u2013", "\u2014", "\u2015"];

function field(key, want) {
  const [name, ...mods] = key.split("|"), n = name.toLowerCase(), has = new Set(mods), vals = [want].flat();
  const all = has.delete("all"), cased = has.delete("cased"), dash = has.delete("windash"), off = has.delete("base64offset"), enc = has.delete("base64");
  const utf = has.delete("wide") || has.delete("utf16le");
  const read = f => cased ? f.raw(n) : f.low(n);
  if (has.has("exists")) return { test: f => (f.low(n) !== undefined) === (vals[0] === true || vals[0] === "true"), can: h => vals[0] === true || vals[0] === "true" ? h(n) : true, fields: [n] };
  let ts;
  if (has.delete("re")) {
    let fl = ""; for (const x of ["i", "m", "s"]) if (has.delete(x)) fl += x;
    const rs = vals.map(v => regex(String(v), fl)); ts = rs.map(r => (v, f) => r.test(f.raw(n)));
  } else if (has.delete("cidr")) ts = vals.map(cidr);
  else if (has.delete("fieldref")) {
    const kind = ["contains", "startswith", "endswith"].find(x => has.delete(x));
    ts = vals.map(v => { const o = String(v).toLowerCase(); return (x, f) => { const y = f.low(o); return y !== undefined && (kind === "contains" ? x.includes(y) : kind === "startswith" ? x.startsWith(y) : kind === "endswith" ? x.endsWith(y) : x === y); }; });
  } else if (["gt", "gte", "lt", "lte"].some(x => has.has(x))) {
    const op = ["gt", "gte", "lt", "lte"].find(x => has.delete(x));
    ts = vals.map(v => { const w = +v; return x => { const y = +x; return !Number.isNaN(y) && (op === "gt" ? y > w : op === "gte" ? y >= w : op === "lt" ? y < w : y <= w); }; });
  } else {
    const kind = ["contains", "startswith", "endswith"].find(x => has.delete(x));
    ts = vals.map(v => {
      if (v === null) return null;
      let forms = [utf ? wide(String(v)) : String(v)];
      if (dash) forms = DASH.map(d => forms[0].replace(/(^|\s)[-\/](?=\w|$)/g, `$1${d}`)).concat(forms);
      if (off || enc) forms = (off ? offsets(forms[0]) : [b64(forms[0])]).map(x => x.replace(/[*?\\]/g, "\\$&"));
      const t = [...new Set(forms)].map(x => text(kind, x));
      return t.length === 1 ? t[0] : x => t.some(g => g(x));
    });
  }
  if (has.size) throw new Error(`Sigma modifier not supported: ${[...has].join(", ")} in "${key}"`);
  const nil = vals.includes(null);
  return {
    fields: [n], can: h => nil || h(n),
    test: f => { const v = read(f); if (v === undefined) return nil; if (v === "" && nil) return true; return all ? ts.every(t => t && t(v, f)) : ts.some(t => t && t(v, f)); },
  };
}

const words = list => { const ts = list.map(w => text("contains", w)); return { test: f => { const v = f.words(); return ts.some(t => t(v)); }, can: () => true, fields: [WORDS] }; };

function selection(sel) {
  if (Array.isArray(sel)) {
    const plain = sel.filter(x => x === null || typeof x !== "object"), any = sel.filter(x => x && typeof x === "object").map(selection);
    if (plain.length) any.push(words(plain));
    return { test: f => any.some(t => t.test(f)), can: h => any.some(t => t.can(h)), fields: any.flatMap(t => t.fields) };
  }
  if (!sel || typeof sel !== "object") return words([sel]);
  const ts = Object.entries(sel).map(([k, v]) => {
    if (k === "|all") { const each = [v].flat().map(w => words([w])); return { test: f => each.every(t => t.test(f)), can: () => true, fields: [WORDS] }; }
    if (k.startsWith("|")) return words([v].flat());
    return field(k, v);
  });
  // Cheapest first: an event number settles most rules at once.
  ts.sort((a, b) => (b.fields[0] === "eventid") - (a.fields[0] === "eventid"));
  return { test: f => { for (const t of ts) if (!t.test(f)) return false; return true; }, can: h => ts.every(t => t.can(h)), fields: ts.flatMap(t => t.fields) };
}

/** Returns { test(event), can(hasField), fields }. Throws on anything it doesn't support. */
export function compile(detection) {
  const sels = {};
  for (const [k, v] of Object.entries(detection)) if (k !== "condition" && k !== "timeframe") sels[k] = selection(v);
  if (typeof detection.condition !== "string") throw new Error("Sigma condition must be one line of text");
  const tokens = detection.condition.match(/\(|\)|[^\s()]+/g) || [];
  let i = 0;
  const is = w => tokens[i]?.toLowerCase() === w;
  const both = (a, b) => ({ test: f => a.test(f) && b.test(f), can: h => a.can(h) && b.can(h) });
  const either = (a, b) => ({ test: f => a.test(f) || b.test(f), can: h => a.can(h) || b.can(h) });
  const atom = () => {
    const t = tokens[i++];
    if (t === undefined) throw new Error("Sigma condition ended early");
    if (t === "(") { const x = or(); if (tokens[i++] !== ")") throw new Error("Missing ) in Sigma condition"); return x; }
    if (t.toLowerCase() === "not") { const x = atom(); return { test: f => !x.test(f), can: () => true }; }
    if ((t === "1" || t === "any" || t.toLowerCase() === "all") && is("of")) {
      i++; const pat = tokens[i++] || "", re = new RegExp("^" + pat.split("*").map(quote).join(".*") + "$");
      const names = Object.keys(sels).filter(n => pat === "them" ? n[0] !== "_" : re.test(n));
      if (!names.length) throw new Error(`Nothing matches "${pat}" in Sigma condition`);
      return names.map(n => sels[n]).reduce(t.toLowerCase() === "all" ? both : either);
    }
    if (!Object.hasOwn(sels, t)) throw new Error(`Unknown name "${t}" in Sigma condition`);
    return sels[t];
  };
  const and = () => { let x = atom(); while (is("and")) { i++; x = both(x, atom()); } return x; };
  const or = () => { let x = and(); while (is("or")) { i++; x = either(x, and()); } return x; };
  const run = or();
  if (i !== tokens.length) throw new Error(`Unexpected "${tokens[i]}" in Sigma condition`);
  return { test: run.test, can: run.can, fields: [...new Set(Object.values(sels).flatMap(s => s.fields))].filter(x => x !== WORDS) };
}
