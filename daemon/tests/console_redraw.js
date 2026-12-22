// SPDX-License-Identifier: Apache-2.0
// The owner's page redraws on a change event (web/console/console.js: quiet, render and the change event's later),
// run with node against stubs: test_console_redraw.py runs it and reads the JSON it prints. From the delta review's
// probe (L-3): a redraw dropped because the owner clicked while it was being made is tried again once they are idle,
// and the owner's own navigation is never discarded by a redraw they didn't ask for.
'use strict';
const fs = require('fs');
const vm = require('vm');

const src = fs.readFileSync(process.argv[2], 'utf8');
const grab = (re, what) => { const m = src.match(re); if (!m) throw new Error('console.js: no ' + what); return m[0]; };
const quietSrc = grab(/^function quiet\(\) \{.*\}$/m, 'quiet()');
const renderSrc = grab(/^let lastClick = 0[\s\S]*?^async function render\([\s\S]*?\n\}\n/m, 'render()');
const laterSrc = grab(/^ {2}const later = async \(\) => \{[\s\S]*?\n {2}\};\n/m, 'later');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function page({ open = false } = {}) {
  const P = { drawn: [], clicks: [], server: 'old', navs: 0, chromes: 0 };
  const fetchOf = (name, ms) => async () => { const s = P.server; await sleep(ms); return [name + ':' + s]; };
  const ctx = {
    setTimeout, clearTimeout, Date, console, P,
    document: {
      querySelector: (q) => (open && q.includes('.decide-open') ? {} : null), activeElement: null,
      addEventListener: (t, f) => { if (t === 'click') P.clicks.push(f); },
    },
    $: () => ({ replaceChildren: (...v) => P.drawn.push(v.join(',')) }),
    view: 'today', arg: null,
    vToday: fetchOf('today', 200), vRecord: fetchOf('record', 300), vProposals: fetchOf('proposals', 200),
    vLimits: fetchOf('limits', 200), vPhone: fetchOf('phone', 200), vDetail: fetchOf('detail', 200),
    nav: async () => { P.navs++; }, chrome: async () => { P.chromes++; }, toast: () => {},
    api: async () => ({}), S: null,
  };
  vm.createContext(ctx);
  vm.runInContext(quietSrc + '\n' + renderSrc + '\nlet pending = null;\n' + laterSrc +
    '\nglobalThis.render = render; globalThis.later = later;\n', ctx);
  P.click = () => P.clicks.forEach((f) => f());
  P.ctx = ctx;
  return P;
}

async function clickMidFetch() {
  const P = page();
  await P.ctx.render();
  P.server = 'NEW';                                  // a change on the daemon: an ask waits
  const p = P.ctx.later();                           // the change event's redraw starts, its fetch in flight
  await sleep(50); P.click();                        // the owner clicks somewhere; the page stays quiet
  await p; await sleep(2600);                        // past the 1.5 s the owner is idle
  return { drawn: P.drawn, chromes: P.chromes };
}

async function noClick() {
  const P = page();
  await P.ctx.render();
  P.server = 'NEW';
  await P.ctx.later(); await sleep(100);
  return { drawn: P.drawn };
}

async function ownNavigationNotDiscarded() {
  // the owner goes to the Record (a 300 ms fetch); a redraw nobody asked for starts while it is on its way, and the
  // owner clicks again during it: the Record still lands, and the redraw comes after, of the Record
  const P = page();
  await P.ctx.render();
  P.click(); P.ctx.view = 'record';
  const mine = P.ctx.render();
  await sleep(50);
  P.server = 'NEW';
  const un = P.ctx.render({ unasked: true });
  await sleep(20); P.click();
  const asked = await mine;
  const unasked = await un;
  await sleep(100);
  const afterNav = P.drawn.slice();
  await P.ctx.later(); await sleep(2600);
  return { unasked, asked, afterNav, drawn: P.drawn };
}

async function navigationWithoutClick() {
  // the owner goes back with the browser (no click): the change event's redraw starts while their drawing is on its
  // way, waits for it, and is tried again: the last drawing is the owner's view with the new state
  const P = page();
  await P.ctx.render();
  P.ctx.view = 'record';
  const mine = P.ctx.render();
  await sleep(50);
  P.server = 'NEW';
  await P.ctx.later();
  const asked = await mine;
  await sleep(2000);
  return { asked, drawn: P.drawn };
}

async function openDecisionKept() {
  // a decision open to sign: the redraw never draws over it, and doesn't try again on its own
  const P = page({ open: true });
  await P.ctx.render();
  const before = P.drawn.length;
  P.server = 'NEW';
  await P.ctx.later(); await sleep(2000);
  return { before, drawn: P.drawn, navs: P.navs };
}

(async () => {
  const out = {};
  const names = { clickMidFetch, noClick, ownNavigationNotDiscarded, navigationWithoutClick, openDecisionKept };
  await Promise.all(Object.entries(names).map(async ([k, f]) => { out[k] = await f(); }));
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
