// Finds passwords, keys and tokens in log events and hides them. Can also swap names and inside addresses for stand-ins.
// It works on patterns, so it can miss a secret in an unusual form. The page says so wherever it offers a cleaned copy.

const PW = "password", KEY = "key", TOK = "token";
// [what it is, words that must be present (lower case), pattern]. The part to hide is the named group `s`.
const RULES = [
  [KEY, ["private key-----"], /(?<s>-----BEGIN [A-Z ]*PRIVATE KEY-----[^]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$))/g],
  [KEY, ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat", "glpat-", "xox", "xapp-", "aiza", "_live_", "sk-", "npm_", "sg.", "hf_", "dop_v1_", "age-secret-key-"], /\b(?<s>(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat[_]\w{20,}|glpat-[\w-]{18,}|xox[abeprs]-[\w-]{10,}|xapp-[\w-]{20,}|AIza[\w-]{30,}|(?:sk|rk|pk)_live_\w{16,}|sk-(?=[\w-]*\d)[\w-]{24,}|npm_\w{30,}|SG\.[\w-]{16,}\.[\w-]{16,}|hf_\w{30,}|dop_v1_\w{40,}|AGE-SECRET-KEY-\w{40,}))/g],
  [TOK, ["eyj"], /\b(?<s>eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)/g],
  [KEY, ["accountkey", "sharedaccesskey", "sharedsecret"], /\b(?:AccountKey|SharedAccessKey|SharedSecret)=(?<s>[A-Za-z0-9+/=]{20,})/gi],
  [KEY, ["sig="], /[?&]sig=(?<s>[^&\s"']{16,})/gi],
  [TOK, ["bearer ", "basic "], /\b(?:Bearer|Basic)[ \t]+(?<s>(?=[A-Za-z]*[\d+/=._~])[A-Za-z0-9+/=._~-]{12,})/gi],
  [TOK, ["authorization"], /\bAuthorization["']?\s*[:=]\s*["']?(?:(?:Token|Negotiate|NTLM|Digest|AWS4-HMAC-SHA256)[ \t]+)?(?<s>(?=[^\s"']*\d)[^\s"',]{12,})/gi],
  [TOK, ["cookie"], /\b(?:Set-)?Cookie["']?\s*[:=]\s*["']?(?<s>(?:[\w.%-]+=[^\s"'\r\n]{4,}|[^\s"';]{16,})[^"'\r\n]*)/gi],
  [PW, ["://"], /:\/\/[^\s:/@"']+:(?<s>[^\s/@"']+)@/g],
  // Command lines
  [PW, ["user"], /\bnet1?(?:\.exe)?["']?[ \t]+user[ \t]+(?:\/\S+[ \t]+)*(?:"[^"\r\n]+"|[^\s/"]+)[ \t]+(?<s>"[^"\r\n]+"|[^\s/*"][^\s"]*)/gi],
  [PW, ["/u"], /\bnet1?(?:\.exe)?["']?[ \t]+use[ \t][^\r\n]{0,300}?\/u(?:ser)?:(?:"[^"\r\n]+"|\S+)[ \t]+(?<s>"[^"\r\n]+"|[^\s/*"][^\s"]*)/gi],
  [PW, ["use"], /\bnet1?(?:\.exe)?["']?[ \t]+use[ \t]+(?:\S:[ \t]+|\*[ \t]+)?\\\\\S+[ \t]+(?<s>"[^"\r\n]+"|[^\s/*"][^\s"]*)/gi],
  [PW, ["convertto-securestring"], /\bConvertTo-SecureString\s+(?:-String\s+)?(?<s>"[^"]+"|'[^']+'|(?![$(])[^\s-]\S*)/gi],
  [PW, [" -p", " /p:", " -w", " -hp"], /\b(?:psexec|paexec|psexec64|wmic|winrs|sshpass|plink|pscp|putty|mysql|mysqldump|mariadb|sqlcmd|bcp|osql|7za?|rar|winrar|smbclient|rpcclient|xfreerdp|ldapsearch|crackmapexec|netexec|nxc)(?:\.exe)?["']?[ \t][^\r\n]{0,600}?(?<=[ \t])(?:-pw[ \t]+|-hp|\/p:|-w[ \t]+|-[pP](?!w[ \t]))[ \t]*(?<s>"[^"\r\n]+"|'[^'\r\n]+'|[^\s"'-][^\s"']*)/g],
  [PW, ["-u", "user"], /\bcurl(?:\.exe)?["']?[ \t][^\r\n]{0,600}?(?<=[ \t])(?:-u|--user|--proxy-user)[ \t=]*["']?[^\s:"']+:(?<s>[^\s"']+)/gi],
  [PW, ["secretsdump", "exec", "getuserspns"], /\b(?:impacket-)?(?:secretsdump|wmiexec|psexec|smbexec|atexec|getuserspns)(?:\.py)?[ \t][^\r\n]{0,300}?["']?[\w.-]+\/[^\s:"'\/]+:(?<s>[^\s@"']+)@/gi],
  [PW, ["pass:"], /\bpass(?:in|out)[ \t]+pass:(?<s>\S+)/gi],
  // name=value, name: value, /name:value, --name value
  [PW, ["password", "passwd", "passphrase", "passcode"], /(?:password|passwd|passphrase|passcode)["']?\s*(?:=|:(?!\/\/))\s*(?<s>"[^"\r\n]+"|'[^'\r\n]+'|[^\s"'&;,)}\]]+)/gi],
  [PW, ["pwd", "pass", "/rp"], /(?:^|[^a-z])(?:pwd|pass|rp)["']?\s*(?:=|:(?!\/\/))\s*(?<s>"[^"\r\n]+"|'[^'\r\n]+'|[^\s"'&;,)}\]]+)/gi],
  [PW, ["pass", "-pwd"], /[ \t]--?(?:password|passwd|passphrase|pass|pwd)[ \t]+(?<s>"[^"\r\n]+"|'[^'\r\n]+'|(?!-)[^\s"']+)/gi],
  [PW, ["/rp", "/pass", "/pwd"], /[ \t]\/(?:rp|password|pass|pwd)[ \t]+(?<s>"[^"\r\n]+"|'[^'\r\n]+'|(?!\/)[^\s"']+)/gi],
  [KEY, ["key", "secret"], /(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|encryption[_-]?key|secret)["']?\s*(?:=|:(?!\/\/))\s*(?<s>"[^"\r\n]+"|'[^'\r\n]+'|[^\s"'&;,)}\]]{6,})/gi],
  [TOK, ["token", "sess"], /(?<!publickey|pipe[_-]|channel[_-]|elevated|cancellation|csrf)(?:token|session[_-]?id|jsessionid|phpsessid|sessid)["']?\s*(?:=|:(?![:\/]))\s*(?<s>(?=["']?[^\s"']*\d)(?!["']?(?:\d+|\{[0-9a-f-]+\}|0x[0-9a-f]+)(?:["'\s&;,)]|$))(?:"[^"\r\n]{12,}"|'[^'\r\n]{12,}'|[^\s"'&;,)}\]]{12,}))/gi],
  // Records of people
  ["card number", null, /(?<![\w.-])(?<s>(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}))([ -]?)\d{4}\2\d{4}\2\d{4}|3[47]\d{2}([ -]?)\d{6}\3\d{5})(?![\w-]|\.\d)/g],
  ["Social Security number", null, /(?<![\w-])(?<s>(?!000|666|9)\d{3}-(?!00)\d\d-(?!0000)\d{4})(?![\w-])/g],
];
const FIELD = /(^|[._-])(new|old|user|admin|db|root|plain|target|current|client|private|api|secret|access|refresh|session|auth|id|bearer|security|smtp|ftp|proxy)*[_-]?(password|passwd|passphrase|pwd|secret|apikey|api_key|privatekey|private_key|secretkey|secret_key|secretaccesskey|secret_access_key|clientsecret|client_secret|accesstoken|access_token|refreshtoken|refresh_token|sessiontoken|session_token|idtoken|id_token|authtoken|auth_token|cookie|set-cookie|authorization)$/i;
// Values that only talk about a secret: flags, Windows message codes, dates, ones already hidden.
const EMPTY = /^(|-|\*+|x+|null|none|n\/a|true|false|yes|no|0|1|%%\d+|0x0|\[?(redacted|hidden|removed|filtered)[^\]]*\]?|<[^>]*>|\$\{?[a-z_.:]+\}?|\$\w+[.[(].*|\$\(.*|(get|read|invoke|new)-\w+.*|%\w+%|%\d|\{\{.*|never|expired|changed|reset|required|incorrect|invalid|wrong|policy|and|or|is|was|has|for|hash|\d{4}-\d\d-\d\dT?.*)$/i;
const luhn = s => { let n = 0, d = false; for (let i = s.length - 1; i >= 0; i--) { const c = s.charCodeAt(i) - 48; if (c < 0 || c > 9) continue; let x = d ? c * 2 : c; if (x > 9) x -= 9; n += x; d = !d; } return n % 10 === 0; };
const unquote = s => /^(["']).*\1$/.test(s) ? s.slice(1, -1) : s;

const utf16 = s => { try { const b = atob(s); let t = ""; for (let i = 0; i + 1 < b.length; i += 2) t += String.fromCharCode(b.charCodeAt(i) | b.charCodeAt(i + 1) << 8); return t; } catch { return ""; } };
const PRIVATE = /(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.]*\d)/g;
const COMMON = /^(system|administrator|admin|guest|root|local service|network service|anonymous logon|nt authority|nt service|window manager|font driver host|iis apppool|defaultapppool|localhost|workgroup|builtin|users|everyone|domain|service|null|sid|-|n\/a|unknown|\d+)$/i;

export class Cleaner {
  /** `names` also swaps user names, system names, inside addresses and mail addresses for stand-ins. */
  constructor({ names = false } = {}) { this.names = names; this.ids = new Map(); this.kinds = {}; this.swap = new Map(); this.n = {}; this.cache = new Map(); }
  /** The same secret always gets the same number, so reuse stays visible without showing it. */
  hide(kind, s) { const k = kind + "\n" + s; let i = this.ids.get(k); if (!i) this.ids.set(k, i = this.kinds[kind] = (this.kinds[kind] || 0) + 1); return `[hidden ${kind} ${i}]`; }
  stand(kind, s) { const k = s.toLowerCase(); let v = this.swap.get(k); if (!v) this.swap.set(k, v = `${kind}-${this.n[kind] = (this.n[kind] || 0) + 1}`); return v; }

  /** Hide secrets in one piece of text. `found`, if given, collects the kinds. */
  text(s, found) {
    if (s.length < 6) return s;
    const old = this.cache.get(s); if (old) { if (found) found.push(...old[1]); return old[0]; }
    const kinds = [], low = s.toLowerCase(), digits = /\d{3}[ -]?\d{2}/.test(s); let out = s;
    for (const [kind, words, re] of RULES) {
      if (words ? !words.some(w => low.includes(w)) : !digits) continue;
      out = out.replace(re, (...a) => {
        const g = a.at(-1).s, all = a[0], v = unquote(g); if (EMPTY.test(v) || v.startsWith("[hidden")) return all;
        if (kind === "card number" && !luhn(v)) return all;
        kinds.push(kind); const at = all.lastIndexOf(g); return all.slice(0, at) + this.hide(kind, v) + all.slice(at + g.length);
      });
    }
    // A hidden PowerShell command can carry a password inside it.
    if (low.includes(" -e")) out = out.replace(/(\s-e(?:n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+["']?)([A-Za-z0-9+/=]{40,})/gi, (all, a, b) => { const k = [], t = utf16(b); if (/[\x20-\x7e]{12}/.test(t)) this.text(t, k); if (!k.length) return all; kinds.push(...k); return `${a}[hidden: encoded command holding a ${k[0]}]`; });
    if (this.cache.size > 100000) this.cache.clear(); if (s.length < 4000) this.cache.set(s, [out, kinds]);
    if (found) found.push(...kinds); return out;
  }
  /** Hide secrets in a value, using its field's name too. */
  value(name, v, found) {
    if (typeof v !== "string") return v;
    if (FIELD.test(name) && !EMPTY.test(v) && v.length > 2 && !/^\d{1,2}$/.test(v)) { const kind = /pass|pwd/i.test(name) ? PW : /key|secret/i.test(name) ? KEY : TOK; found?.push(kind); return this.hide(kind, v); }
    return this.text(v, found);
  }
  /** Learn the user and system names in an event, so they can be swapped wherever they appear. */
  learn(f) {
    for (const [kind, s] of [["user", f.user], ["system", f.host]]) {
      for (const x of String(s).split(/[\\@]/).concat(kind === "system" ? [String(s).split(".")[0]] : [])) { const v = x.trim(); if (v.length > 2 && !COMMON.test(v) && !/^\d{1,3}(\.\d{1,3}){3}$/.test(v) && !/^S-1-/.test(v)) this.stand(kind, v); }
    }
  }
  swapNames(s) {
    return s.replace(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g, m => this.stand("user", m)).replace(/\bS-1-5-21(?:-\d+){3}(-\d+)?/g, (m, r) => this.stand("domain", m.slice(0, m.length - (r || "").length)) + (r || ""))
      .replace(PRIVATE, m => this.stand("inside", m)).replace(/[A-Za-z0-9_][\w$.-]*/g, m => {
        const hit = this.swap.get(m.toLowerCase()); if (hit) return hit;
        return m.includes(".") ? m.split(".").map(p => p.length > 2 && this.swap.get(p.toLowerCase()) || p).join(".") : m;
      });
  }
  /** A cleaned copy of one event. */
  event(e) {
    const walk = (v, name, depth) => {
      if (typeof v === "string") { const t = v.trim(); if (depth < 8 && (t[0] === "{" || t[0] === "[") && t.length > 1) { try { return JSON.stringify(walk(JSON.parse(t), name, depth + 1)); } catch { /* plain text */ } } const s = this.value(name, v); return this.names ? this.swapNames(s) : s; }
      if (Array.isArray(v)) return v.map(x => { const n = x && typeof x === "object" && (x["@Name"] || x.Name || x["#attributes"]?.Name); return n && "#text" in x ? { ...x, "#text": walk(x["#text"], String(n), depth + 1) } : walk(x, name, depth + 1); });
      if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k === "#text" ? name : k, depth + 1)]));
      return v;
    };
    return walk(e, "", 0);
  }
}

/** A cleaned copy of a whole log, one JSON event per line. */
export function cleanLog(events, { names = false, flatten }) {
  const c = new Cleaner({ names }); if (names) for (const e of events) c.learn(flatten(e));
  return { text: events.map(e => JSON.stringify(c.event(e))).join("\n") + "\n", kinds: c.kinds, swapped: c.swap.size };
}

/** Counts secrets while events go by, and remembers where they were, never what they were. */
export class Secrets {
  constructor() { this.cleaner = new Cleaner(); this.at = new Map(); this.events = 0; }
  add(f) {
    const found = []; let field = "";
    for (const [path, v] of f.entries) { const n = found.length; this.cleaner.value(path, typeof v === "string" ? v : "", found); if (found.length > n && !field) field = path.slice(path.lastIndexOf(".") + 1); }
    if (!found.length) return; this.events++;
    for (const kind of new Set(found)) { const k = `${kind}\n${f.host}\n${field}`; let r = this.at.get(k); if (!r) this.at.set(k, r = { kind, host: f.host, field, count: 0, first: null }); r.count++; if (f.time !== null && (r.first === null || f.time < r.first)) r.first = f.time; }
  }
  finish() { return { events: this.events, kinds: { ...this.cleaner.kinds }, where: [...this.at.values()].sort((a, b) => b.count - a.count) }; }
}
