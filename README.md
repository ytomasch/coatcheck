# coatcheck

First-party web analytics that never stores an IP address — and can therefore
be explained, completely, in one paragraph a stranger would trust.

## The finding

Most privacy policies are long because the data practices are complicated.
Invert it: **decide the privacy page first, then make the code keep it.** If
identity is only a random number in a first-party cookie — a coat-check
ticket, no name on it — and the IP address is never written anywhere, then
"what does this site know about me" has a one-paragraph answer, the analytics
can't be blocked the way third-party trackers are (there is no third party),
and a full theft of the analytics directory yields random ticket numbers and
reading times. Under a typical breach-notification statute, nothing that
qualifies as personal information was ever on disk to steal.

The disclosure page becomes the spec. If the code ever collects one thing
more, the page changes in the same commit — or the change is wrong.

## The second finding: excluding yourself, without IPs

Your own visits skew a small site's stats worse than anything. Every analytics
product solves this by storing and matching IPs. If you refuse to store them,
three checks — all in memory, for the lifetime of one request — do it anyway:

1. **Compare, don't store.** If your household and VPN devices egress through
   the same connection the server does (home server, tunnel, or NAT), then
   `clientIP === server's own public IP` identifies the whole household. The
   server asks an echo service for its own address every 15 minutes and holds
   it in memory. Nothing about the comparison is ever written.
2. **The proxy-absence trick.** When all public traffic must arrive through a
   CDN/tunnel (so the real-IP header is always present), a request *without*
   that header cannot be a visitor. It is you, curling from the box. Zero
   configuration catches all of it (`requireProxyHeader: true`).
3. **An opt-out cookie** (`/no-count`-style page) for your own devices that
   roam off the VPN. Unlinked; harmless if a stranger finds it — they uncount
   themselves.

## What it answers

- **When do real people visit** — bots flagged by UA, visits sessionized on a
  30-minute gap (a self-refreshing page stays one visit), hourly/daily counts.
- **What do they actually read** — a ~50-line inline script counts seconds
  each section is on a *visible* screen (asleep tabs don't count) plus scroll
  depth, and reports via `sendBeacon`.
- **When someone becomes a regular** — the ticket makes "same browser again"
  visible; a regular is N distinct days in the window (default 3), dated from
  the day they crossed.

## What is written down

One JSONL line per pageview: timestamp, path, ticket number (or null), new-or
-returning, GPC flag, bot flag, referring *hostname* only, UA string (160
chars). One line per dwell report: ticket, per-view id, seconds per section,
scroll depth. That is the complete list.

Never written: IP addresses, names, anything typed, anything about other
sites. Browsers sending Global Privacy Control get no cookie at all and are
counted anonymously.

## Usage

Framework-neutral — the handlers only touch node-core request/response shapes,
so plain `http`, Express, or anything else works:

```js
const http = require('http');
const { createAnalytics } = require('coatcheck');

const cc = createAnalytics({
  dir: '/var/lib/myapp/analytics',
  timeZone: 'America/New_York',
  sections: { intro: 'Introduction', api: 'API reference', faq: 'FAQ' },
  ownHosts: ['docs.example.com'],
  requireProxyHeader: true,          // only if ALL public traffic rides your proxy/tunnel
});

http.createServer((req, res) => {
  if (req.url === '/beacon' && req.method === 'POST') return cc.beacon(req, res);
  if (req.url === '/no-count') return cc.optOutPage(req, res);
  if (req.url === '/report') { res.end(JSON.stringify(cc.report(30))); return; } // auth this!
  cc.pageview(req, res);             // sets the ticket, logs the hit
  res.setHeader('Content-Type', 'text/html');
  res.end(`<main>
    <section id="intro">…</section>
    <section id="api">…</section>
    <section id="faq">…</section>
    <script>${cc.clientScript({ beaconPath: '/beacon' })}</script>
  </main>`);
}).listen(8080);
```

`report(nDays)` returns plain data: visits, uniques, anonymous count, daily and
hourly distributions, the regulars list, and per-section reading time. Render
it however you like — and keep it behind your own auth.

## Design notes, paid for in production

- **`navigator.sendBeacon` ships JSON as `text/plain`.** A content-type-based
  body parser will never see it. Read the raw body (4 KB cap here).
- **Beacons are cumulative per page-view; aggregate with MAX, never SUM.**
  Each report includes all previous seconds for that view. Summing
  double-counts every earlier report inside every later one.
- **Send an immediate hello beacon.** A first send delayed even 3 seconds
  loses real short visits (measured), and some browsers never fire
  `pagehide`. The hello marks a real browser; dwell arrives in updates.
- **Dwell ticks discard gaps over 2 seconds** — that time was a sleeping tab,
  not reading.
- **Session gap (30 min) must exceed any self-refresh interval** on the
  measured pages, or an open tab becomes an endless stream of "visits".
- Analytics must never break the page: every write path is wrapped; failures
  are silent by design.

## Tests

`node --test` — 23 tests, no dependencies. The privacy claims are
**mutation-tested**: writing the client IP into records fails 1 test
specifically guarding it; deleting the self-traffic filter fails 4; summing
cumulative beacons instead of taking the max fails 1; ignoring Global Privacy
Control fails 1. A green suite after each revert confirms the tests
discriminate on the properties they name.

## License

MIT © 2026 Amur Labs LLC
