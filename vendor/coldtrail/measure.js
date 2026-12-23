// Finds how far back a log export really goes. Reads text only; nothing is uploaded or stored.
const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const ISO = /\b((?:19|20)\d\d)[-/](0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])[T ]([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?:[.,]\d+)?\s?(Z|[+-]\d\d:?\d\d)?/;
const CLF = /\b(\d{1,2})\/([A-Z][a-z]{2})\/((?:19|20)\d\d):(\d\d):(\d\d):(\d\d) ([+-]\d{4})/;
const EPOCH = /(?:^|[^\d.])(1[0-9]{9})(?:\d{3})?(?:\.\d+)?(?=[^\d]|$)/;

const zone = z => !z || z === "Z" ? 0 : (z[0] === "-" ? -1 : 1) * (+z.slice(1, 3) * 60 + +z.slice(-2)) * 60000;

/** Time of one log line in ms, or null. Lines with no year (old syslog) are not guessed at. */
export function stamp(line) {
  let m = ISO.exec(line);
  if (m) {
    const t = Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
    return new Date(t).getUTCDate() === +m[3] ? t - zone(m[7]) : null;
  }
  m = CLF.exec(line);
  if (m && m[2].toLowerCase() in MON) return Date.UTC(+m[3], MON[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]) - zone(m[7]);
  m = EPOCH.exec(line);
  return m ? +m[1] * 1000 : null;
}

export function measurer(now = Date.now()) {
  const days = new Set(); let lines = 0, dated = 0, first = Infinity, last = -Infinity, future = 0;
  return {
    add(line) {
      if (!line.trim()) return;
      lines++;
      const t = stamp(line);
      if (t === null) return;
      if (t > now + 86400000) { future++; return; }
      dated++; if (t < first) first = t; if (t > last) last = t;
      days.add(Math.floor(t / 86400000));
    },
    result() {
      if (!dated) return { lines, dated, future, ok: false };
      const d = [...days].sort((a, b) => a - b); let gap = 0, gapFrom = null;
      for (let i = 1; i < d.length; i++) if (d[i] - d[i - 1] - 1 > gap) { gap = d[i] - d[i - 1] - 1; gapFrom = d[i - 1] + 1; }
      return {
        ok: true, lines, dated, future, first, last,
        reach: Math.floor((now - first) / 86400000), // days back from today
        stale: Math.floor((now - last) / 86400000),
        gap, gapFrom: gapFrom === null ? null : gapFrom * 86400000,
      };
    },
  };
}
