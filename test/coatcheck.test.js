'use strict';
const { test, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createAnalytics } = require('..');

// ---- tiny req/res doubles (framework-neutral: only node-core shapes) --------

function mkReq({ url = '/', method = 'GET', headers = {}, ip = '198.51.100.7', body = null } = {}) {
  const handlers = {};
  return {
    url, method, headers,
    socket: { remoteAddress: ip },
    on(ev, cb) { handlers[ev] = cb; return this; },
    _run() { if (body !== null && handlers.data) handlers.data(body); if (handlers.end) handlers.end(); },
  };
}
function mkRes() {
  return {
    headers: {}, statusCode: 200, body: null, ended: false,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    end(b) { this.ended = true; this.body = b ?? this.body; },
  };
}

let dir, cc;
function fresh(opts = {}) {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'coatcheck-'));
  cc = createAnalytics({
    dir, timeZone: 'UTC',
    sections: { intro: 'Introduction', detail: 'The details' },
    selfIps: ['203.0.113.50'],
    ownHosts: ['example.com'],
    ...opts,
  });
  return cc;
}
beforeEach(() => fresh());

const readAll = prefix => {
  const out = [];
  for (const f of fs.readdirSync(dir).filter(f => f.startsWith(prefix))) {
    for (const l of fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n')) {
      if (l) out.push(JSON.parse(l));
    }
  }
  return out;
};
const rawFiles = () => fs.readdirSync(dir)
  .map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('');

const UA = 'Mozilla/5.0 (TestBrowser; like Gecko) Reader/1.0';

// ---- pageview: the ticket ----------------------------------------------------

test('first visit gets a random 32-hex ticket and is logged fresh', () => {
  const res = mkRes();
  cc.pageview(mkReq({ headers: { 'user-agent': UA } }), res);
  const m = /cc_id=([a-f0-9]{32});/.exec(res.headers['set-cookie']);
  assert.ok(m, 'sets a 32-hex cookie');
  assert.match(res.headers['set-cookie'], /HttpOnly/);
  assert.match(res.headers['set-cookie'], /SameSite=Lax/);
  const [hit] = readAll('hits');
  assert.equal(hit.vid, m[1]);
  assert.equal(hit.fresh, true);
  assert.equal(hit.bot, false);
});

test('returning ticket is honored and not reissued', () => {
  const vid = 'a'.repeat(32);
  const res = mkRes();
  cc.pageview(mkReq({ headers: { 'user-agent': UA, cookie: `cc_id=${vid}` } }), res);
  assert.equal(res.headers['set-cookie'], undefined);
  assert.equal(readAll('hits')[0].vid, vid);
  assert.equal(readAll('hits')[0].fresh, false);
});

test('Global Privacy Control: no cookie is set, visit counts anonymously', () => {
  const res = mkRes();
  cc.pageview(mkReq({ headers: { 'user-agent': UA, 'sec-gpc': '1' } }), res);
  assert.equal(res.headers['set-cookie'], undefined);
  const [hit] = readAll('hits');
  assert.equal(hit.vid, null);
  assert.equal(hit.gpc, true);
});

test('bots get no cookie and are flagged', () => {
  const res = mkRes();
  cc.pageview(mkReq({ headers: { 'user-agent': 'Googlebot/2.1' } }), res);
  assert.equal(res.headers['set-cookie'], undefined);
  assert.equal(readAll('hits')[0].bot, true);
});

test('an empty user-agent is a bot', () => {
  cc.pageview(mkReq({ headers: {} }), mkRes());
  assert.equal(readAll('hits')[0].bot, true);
});

test('referer keeps the hostname only; own hosts count as internal navigation', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': UA, referer: 'https://search.example.org/q?terms=secret+stuff' } }), mkRes());
  cc.pageview(mkReq({ headers: { 'user-agent': UA, referer: 'https://example.com/some/page' } }), mkRes());
  const hits = readAll('hits');
  assert.equal(hits[0].ref, 'search.example.org');
  assert.equal(hits[1].ref, null);
});

test('user-agent is truncated to 160 chars', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': 'Mozilla/5.0 ' + 'x'.repeat(500) } }), mkRes());
  assert.equal(readAll('hits')[0].ua.length, 160);
});

// ---- the promise: no IP is ever written --------------------------------------

test('NO record ever contains the client IP — header or socket', () => {
  const req = mkReq({ headers: { 'user-agent': UA, 'cf-connecting-ip': '198.51.100.77' }, ip: '192.0.2.33' });
  cc.pageview(req, mkRes());
  const breq = mkReq({
    method: 'POST', headers: { 'user-agent': UA, 'cf-connecting-ip': '198.51.100.77' }, ip: '192.0.2.33',
    body: JSON.stringify({ v: 'view1', p: '/', t: 30, d: 50, s: { intro: 10 } }),
  });
  cc.beacon(breq, mkRes());
  breq._run();
  const raw = rawFiles();
  assert.ok(raw.length > 0, 'records were written');
  assert.ok(!raw.includes('198.51.100.77'), 'proxy-header IP never written');
  assert.ok(!raw.includes('192.0.2.33'), 'socket IP never written');
});

// ---- the self-filter: your own visits are never records ----------------------

test('opt-out cookie: nothing is written at all', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': UA, cookie: 'cc_optout=1' } }), mkRes());
  assert.equal(fs.readdirSync(dir).length, 0);
});

test('a visit from a self IP (via proxy header) is never written', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': UA, 'cf-connecting-ip': '203.0.113.50' } }), mkRes());
  assert.equal(fs.readdirSync(dir).length, 0);
});

test('a visit from a self IP (via socket) is never written', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': UA }, ip: '203.0.113.50' }), mkRes());
  assert.equal(fs.readdirSync(dir).length, 0);
});

test('requireProxyHeader: a request that skipped the proxy is yours, not a visitor', () => {
  fresh({ requireProxyHeader: true });
  cc.pageview(mkReq({ headers: { 'user-agent': UA } }), mkRes());
  assert.equal(fs.readdirSync(dir).length, 0);
  cc.pageview(mkReq({ headers: { 'user-agent': UA, 'cf-connecting-ip': '198.51.100.7' } }), mkRes());
  assert.equal(readAll('hits').length, 1);
});

test('an outside visitor IS written', () => {
  cc.pageview(mkReq({ headers: { 'user-agent': UA, 'cf-connecting-ip': '198.51.100.7' } }), mkRes());
  assert.equal(readAll('hits').length, 1);
});

test('internal beacons are dropped too', () => {
  const req = mkReq({ method: 'POST', headers: { cookie: 'cc_optout=1' }, body: JSON.stringify({ v: 'v1', t: 5 }) });
  const res = mkRes();
  cc.beacon(req, res);
  req._run();
  assert.equal(res.statusCode, 204);
  assert.equal(fs.readdirSync(dir).length, 0);
});

// ---- beacon hygiene ------------------------------------------------------------

function sendBeacon(payload, headers = { 'user-agent': UA }) {
  const req = mkReq({ method: 'POST', headers, body: typeof payload === 'string' ? payload : JSON.stringify(payload) });
  const res = mkRes();
  cc.beacon(req, res);
  req._run();
  return res;
}

test('valid beacon is recorded with clamped fields', () => {
  sendBeacon({ v: 'view1', p: '/page', t: 99999999, d: 250, s: { intro: 10.7, detail: 99999999, bogus: 5 } });
  const [b] = readAll('beacons');
  assert.equal(b.view, 'view1');
  assert.equal(b.total, 86400);
  assert.equal(b.depth, 100);
  assert.equal(b.secs.intro, 11);
  assert.equal(b.secs.detail, 86400);
  assert.equal(b.secs.bogus, undefined, 'unknown sections are dropped');
});

test('oversize beacon body is dropped', () => {
  sendBeacon('{"v":"x","pad":"' + 'y'.repeat(5000) + '"}');
  assert.equal(fs.readdirSync(dir).length, 0);
});

test('malformed and unidentified beacons are dropped', () => {
  sendBeacon('this is not json');
  sendBeacon({ t: 30 });                       // no view id
  sendBeacon({ v: 'x'.repeat(21), t: 30 });    // view id too long
  assert.equal(fs.readdirSync(dir).length, 0);
});

// ---- reporting -----------------------------------------------------------------

function writeHit(ts, vid, over = {}) {
  fs.appendFileSync(path.join(dir, `hits-${ts.slice(0, 10)}.jsonl`),
    JSON.stringify({ ts, path: '/', vid, fresh: false, gpc: false, bot: false, ref: null, ua: UA, ...over }) + '\n');
}
function writeBeacon(ts, view, total, secs = {}) {
  fs.appendFileSync(path.join(dir, `beacons-${ts.slice(0, 10)}.jsonl`),
    JSON.stringify({ ts, vid: 'b'.repeat(32), view, path: '/', total, depth: 40, secs }) + '\n');
}
const today = d => new Date(Date.now() - d * 864e5).toISOString();

test('visits sessionize on the gap: close hits merge, a long gap splits', () => {
  const vid = 'c'.repeat(32);
  const base = Date.now() - 3600e3 * 5;
  writeHit(new Date(base).toISOString(), vid);
  writeHit(new Date(base + 10 * 60e3).toISOString(), vid);   // 10 min later: same visit
  writeHit(new Date(base + 2 * 3600e3).toISOString(), vid);  // 2 h later: new visit
  assert.equal(cc.report(7).visits, 2);
  assert.equal(cc.report(7).uniques, 1);
});

test('a regular is N distinct days, dated from the day they crossed', () => {
  const vid = 'd'.repeat(32);
  for (const d of [6, 4, 2]) writeHit(today(d), vid);
  writeHit(today(3), 'e'.repeat(32)); // two days only
  writeHit(today(1), 'e'.repeat(32));
  const r = cc.report(30);
  assert.equal(r.regulars.length, 1);
  assert.equal(r.regulars[0].vid, 'dddddddd');
  assert.equal(r.regulars[0].days, 3);
  assert.equal(r.regulars[0].since, today(2).slice(0, 10), 'since = the 3rd distinct day');
});

test('bots are excluded from reports; GPC visitors count anonymously', () => {
  writeHit(today(1), null, { bot: true });
  writeHit(today(1), null, { gpc: true, ua: 'SomeHumanBrowser/1.0' });
  const r = cc.report(7);
  assert.equal(r.visits, 1);
  assert.equal(r.anonymous, 1);
});

test('cumulative beacons: reading time takes the MAX per view, never the sum', () => {
  writeBeacon(today(1), 'viewA', 10, { intro: 5 });
  writeBeacon(today(1), 'viewA', 50, { intro: 20, detail: 12 });
  const r = cc.report(7);
  assert.equal(r.reading.views, 1);
  assert.equal(r.reading.avgTotalSec, 50, 'max(10,50), not 10+50');
  const intro = r.reading.sections.find(s => s.key === 'intro');
  assert.equal(intro.avgSec, 20);
});

// ---- opt-out page + client script ----------------------------------------------

test('opt-out page sets the long-lived opt-out cookie', () => {
  const res = mkRes();
  cc.optOutPage(mkReq({}), res);
  assert.match(res.headers['set-cookie'], /cc_optout=1/);
  assert.match(res.headers['set-cookie'], /HttpOnly/);
  assert.ok(res.ended);
});

test('client script embeds the section ids and beacon path, and parses', () => {
  const js = cc.clientScript({ beaconPath: '/b' });
  assert.ok(js.includes('"intro"') && js.includes('"detail"'));
  assert.ok(js.includes('"/b"'));
  assert.doesNotThrow(() => new Function(js));
});
