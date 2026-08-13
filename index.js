// coatcheck — first-party web analytics that never stores an IP address.
//
// Identity is a coat-check ticket: a random number in an HttpOnly first-party
// cookie. It carries no information; it only lets two visits say "same
// browser". Everything the server writes is a JSONL line you could read to
// your grandmother, which makes an honest plain-words privacy page possible —
// and that page becomes the spec: if this module ever collects one thing
// more, the page changes in the same commit, or the change is wrong.
//
// The IP address is used for exactly one thing, in memory, for the duration
// of one request: deciding whether the visit is YOURS (see selfIps below).
// It is never written anywhere, so a full theft of the analytics directory
// yields random ticket numbers and reading times — nothing else.
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_BOT_RE = /bot|crawl|spider|slurp|preview|fetch|monitor|scan|probe|curl|wget|python|node|java|headless|lighthouse|pingdom|uptime/i;

// Default self-IP provider: this server's own public egress address. When
// your household LAN and VPN devices egress through the same connection the
// server does (home server, tunnel, or NAT), one equality check excludes the
// whole household — with nothing stored and nothing configured.
async function defaultSelfIps() {
  const res = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`ipify ${res.status}`);
  const ip = (await res.text()).trim();
  if (!/^[0-9a-f.:]+$/i.test(ip)) throw new Error('unparseable ip');
  return [ip];
}

function createAnalytics(opts = {}) {
  const {
    dir,                             // required: writable directory for JSONL files
    timeZone = 'UTC',                // day/hour bucketing for reports
    sections = {},                   // { sectionId: 'Human label' } the client script may report
    cookieName = 'cc_id',            // the coat-check ticket
    optOutCookie = 'cc_optout',      // "never count this browser"
    botPattern = DEFAULT_BOT_RE,
    clientIpHeader = 'cf-connecting-ip', // header your proxy/CDN sets; falls back to the socket
    // When ALL public traffic must arrive via your proxy/tunnel, a request
    // without the header cannot be a visitor — it is you, testing. Leave
    // false unless that invariant genuinely holds for your deployment.
    requireProxyHeader = false,
    // Your own addresses: an array, an async () => string[], or false to
    // disable. Matching visits are never logged. Checked in memory only.
    selfIps = defaultSelfIps,
    selfIpRefreshMs = 15 * 60e3,
    ownHosts = [],                   // referers from these hosts are internal navigation, not sources
    sessionGapMin = 30,              // a gap longer than this starts a new visit
    regularDays = 3,                 // distinct days within the window that make a "regular"
    cookieMaxAge = 34560000,         // 400 days — the longest modern browsers keep cookies anyway
  } = opts;
  if (!dir) throw new Error('coatcheck: dir is required');
  fs.mkdirSync(dir, { recursive: true });

  const utcDay = ts => new Date(ts).toISOString().slice(0, 10);
  const dayFmt = new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' });
  const hourFmt = new Intl.DateTimeFormat('en-US', { timeZone, hour: 'numeric', hour12: false });

  const append = (prefix, entry) => {
    try { fs.appendFileSync(path.join(dir, `${prefix}-${utcDay(Date.now())}.jsonl`), JSON.stringify(entry) + '\n'); }
    catch { /* analytics must never break the page */ }
  };

  const cookies = req => {
    const out = {};
    for (const part of (req.headers.cookie || '').split(';')) {
      const i = part.indexOf('=');
      if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    return out;
  };

  const reqPath = req => (req.url || '/').split('?')[0];

  // ---- self-traffic filter -------------------------------------------------
  let selfList = Array.isArray(selfIps) ? selfIps : [];
  if (typeof selfIps === 'function') {
    const refresh = async () => {
      try { selfList = await selfIps(); }
      catch { /* keep last known; the other checks still work */ }
    };
    refresh();
    setInterval(refresh, selfIpRefreshMs).unref();
  }

  function clientIp(req) {
    return req.headers[clientIpHeader] || req.socket?.remoteAddress || null;
  }

  function isInternal(req) {
    if (cookies(req)[optOutCookie] === '1') return true;
    if (requireProxyHeader && !req.headers[clientIpHeader]) return true;
    const ip = clientIp(req);
    return ip !== null && selfList.includes(ip);
  }

  // ---- collection ------------------------------------------------------------

  // Call once per successful HTML render. Never throws, never writes an IP.
  function pageview(req, res) {
    try {
      if (isInternal(req)) return; // our own devices: no cookie, no record
      const ua = String(req.headers['user-agent'] || '');
      const bot = !ua || botPattern.test(ua);
      const gpc = req.headers['sec-gpc'] === '1';
      let vid = /^[a-f0-9]{32}$/.test(cookies(req)[cookieName] || '') ? cookies(req)[cookieName] : null;
      let fresh = false;
      if (!vid && !bot && !gpc) {
        vid = crypto.randomBytes(16).toString('hex');
        fresh = true;
        res.setHeader('Set-Cookie',
          `${cookieName}=${vid}; Max-Age=${cookieMaxAge}; Path=/; Secure; HttpOnly; SameSite=Lax`);
      }
      let ref = null;
      try { ref = new URL(req.headers.referer).hostname; } catch { /* none/opaque */ }
      if (ref && ownHosts.includes(ref)) ref = null;
      append('hits', { ts: new Date().toISOString(), path: reqPath(req), vid, fresh, gpc, bot, ref, ua: ua.slice(0, 160) });
    } catch { /* never break the page */ }
  }

  // POST handler for the client script. navigator.sendBeacon ships JSON as
  // text/plain, so read the raw body (4KB cap) — a content-type parser will
  // never see it.
  function beacon(req, res) {
    let body = '';
    let over = false;
    req.on('data', c => { if ((body += c).length > 4096) over = true; });
    req.on('end', () => {
      res.statusCode = 204;
      res.end();
      if (over || isInternal(req)) return;
      try {
        const b = JSON.parse(body);
        if (typeof b.v !== 'string' || !b.v || b.v.length > 20) return;
        const vid = /^[a-f0-9]{32}$/.test(cookies(req)[cookieName] || '') ? cookies(req)[cookieName] : null;
        const secs = {};
        for (const k of Object.keys(sections)) {
          const v = Number(b.s?.[k]);
          if (v > 0) secs[k] = Math.min(Math.round(v), 86400);
        }
        append('beacons', {
          ts: new Date().toISOString(), vid, view: b.v, path: String(b.p || '').slice(0, 64),
          total: Math.min(Math.max(0, Math.round(Number(b.t) || 0)), 86400),
          depth: Math.min(Math.max(0, Math.round(Number(b.d) || 0)), 100),
          secs,
        });
      } catch { /* malformed — drop */ }
    });
  }

  // Self-service opt-out page for your own off-VPN devices. Unlinked by
  // convention; harmless if a stranger finds it (they uncount themselves).
  function optOutPage(req, res) {
    res.setHeader('Set-Cookie', `${optOutCookie}=1; Max-Age=${cookieMaxAge}; Path=/; Secure; HttpOnly; SameSite=Lax`);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><meta name="robots" content="noindex"><title>Not counted</title>' +
      '<body style="font:19px/1.6 Georgia,serif;text-align:center;padding:60px 20px">' +
      '<h1>Okay — this browser won\'t be counted.</h1>' +
      '<p>Visits from this browser are now left out of the statistics.<br>Clearing this site\'s cookies undoes it.</p>' +
      '<p><a href="/">Back to the site</a></p>');
  }

  // ---- the client script -----------------------------------------------------

  // Inline this (or serve it) on measured pages. It counts seconds each
  // section is actually on a VISIBLE screen and reports cumulative totals.
  // Send an immediate hello: a first send delayed even 3 seconds loses real
  // short visits (measured), and some browsers never fire pagehide.
  function clientScript({ beaconPath = '/beacon' } = {}) {
    const ids = JSON.stringify(Object.keys(sections));
    return `(function () {
  if (!navigator.sendBeacon || !window.IntersectionObserver) return;
  var view = Math.random().toString(36).slice(2, 14);
  var secs = {}, vis = {}, depth = 0, total = 0, dirty = false;
  var last = Date.now();
  var io = new IntersectionObserver(function (es) {
    es.forEach(function (e) { vis[e.target.id] = e.isIntersecting; });
  }, { threshold: 0.4 });
  ${ids}.forEach(function (id) {
    var el = document.getElementById(id);
    if (el) io.observe(el);
  });
  setInterval(function () {
    var now = Date.now(), dt = (now - last) / 1000;
    last = now;
    /* dt > 2s means the tab was asleep — that time wasn't reading time */
    if (document.visibilityState !== 'visible' || dt <= 0 || dt > 2) return;
    total += dt; dirty = true;
    for (var id in vis) if (vis[id]) secs[id] = (secs[id] || 0) + dt;
    var d = Math.round(100 * (window.scrollY + window.innerHeight) / document.body.scrollHeight);
    if (d > depth) depth = Math.min(d, 100);
  }, 1000);
  function send(force) {
    if (!dirty && !force) return;
    dirty = false;
    var s = {};
    for (var id in secs) s[id] = Math.round(secs[id]);
    navigator.sendBeacon(${JSON.stringify(beaconPath)}, JSON.stringify({ v: view, p: location.pathname, t: Math.round(total), d: depth, s: s }));
  }
  send(true);
  setInterval(send, 30000);
  window.addEventListener('pagehide', send);
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden') send();
  });
})();`;
  }

  // ---- reporting ---------------------------------------------------------------

  const readDays = (prefix, nDays) => {
    const out = [];
    const cut = Date.now() - nDays * 864e5;
    let files = [];
    try { files = fs.readdirSync(dir).filter(f => f.startsWith(prefix + '-')).sort(); } catch { }
    for (const f of files) {
      const m = f.match(/(\d{4}-\d{2}-\d{2})/);
      if (!m || new Date(m[1] + 'T23:59:59Z').getTime() < cut) continue;
      for (const l of fs.readFileSync(path.join(dir, f), 'utf8').split('\n')) {
        if (!l) continue;
        try { out.push(JSON.parse(l)); } catch { }
      }
    }
    return out;
  };

  // The three questions: when do real people visit, what do they read, and
  // who has become a regular. A "visit" is a run of hits with gaps under
  // sessionGapMin (self-refreshing pages stay one visit); a "regular" is
  // regularDays distinct days in the window, dated from the day they crossed.
  function report(nDays = 30) {
    const hits = readDays('hits', nDays).filter(h => !h.bot);
    const beacons = readDays('beacons', nDays);

    const byVisitor = new Map();
    for (const h of hits) {
      const key = h.vid || 'anon:' + (h.ua || '?');
      let v = byVisitor.get(key);
      if (!v) { v = { vid: h.vid, ts: [], days: new Set() }; byVisitor.set(key, v); }
      const t = new Date(h.ts).getTime();
      v.ts.push(t);
      v.days.add(dayFmt.format(new Date(t)));
    }

    const daily = new Map();
    const hourly = Array(24).fill(0);
    let visits = 0;
    for (const v of byVisitor.values()) {
      v.ts.sort((a, b) => a - b);
      let last = -Infinity;
      for (const t of v.ts) {
        if (t - last > sessionGapMin * 60e3) {
          visits++;
          const day = dayFmt.format(new Date(t));
          let d = daily.get(day);
          if (!d) { d = { visits: 0, uniques: new Set() }; daily.set(day, d); }
          d.visits++;
          hourly[Number(hourFmt.format(new Date(t))) % 24]++;
        }
        if (v.vid) daily.get(dayFmt.format(new Date(t)))?.uniques.add(v.vid);
        last = t;
      }
    }

    const regulars = [];
    for (const v of byVisitor.values()) {
      if (!v.vid || v.days.size < regularDays) continue;
      const days = [...v.days].sort();
      regulars.push({ vid: v.vid.slice(0, 8), days: v.days.size, since: days[regularDays - 1], first: days[0], lastSeen: days[days.length - 1] });
    }
    regulars.sort((a, b) => (a.since < b.since ? 1 : -1));

    // Beacons carry cumulative per-view totals: take the MAX per view id.
    // Summing double-counts every earlier report inside every later one.
    const byView = new Map();
    for (const b of beacons) {
      const prev = byView.get(b.view);
      if (!prev || b.total >= prev.total) byView.set(b.view, b);
    }
    const secTotals = {}, secViews = {};
    let readViews = 0, readTotal = 0, depthTotal = 0;
    for (const b of byView.values()) {
      readViews++; readTotal += b.total; depthTotal += b.depth || 0;
      for (const [k, s] of Object.entries(b.secs || {})) {
        secTotals[k] = (secTotals[k] || 0) + s;
        secViews[k] = (secViews[k] || 0) + 1;
      }
    }
    const secOut = Object.keys(sections).map(k => ({
      key: k, label: sections[k],
      totalMin: Math.round((secTotals[k] || 0) / 60),
      avgSec: secViews[k] ? Math.round(secTotals[k] / secViews[k]) : 0,
    })).sort((a, b) => b.totalMin - a.totalMin);

    return {
      nDays, visits,
      uniques: [...byVisitor.values()].filter(v => v.vid).length,
      anonymous: [...byVisitor.values()].filter(v => !v.vid).length,
      daily: [...daily.entries()].sort().map(([day, d]) => ({ day, visits: d.visits, uniques: d.uniques.size })),
      hourly, regulars,
      reading: { views: readViews, avgTotalSec: readViews ? Math.round(readTotal / readViews) : 0, avgDepth: readViews ? Math.round(depthTotal / readViews) : 0, sections: secOut },
    };
  }

  return { pageview, beacon, optOutPage, clientScript, report, isInternal };
}

module.exports = { createAnalytics };
