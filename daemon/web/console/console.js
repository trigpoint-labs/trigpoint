// SPDX-License-Identifier: Apache-2.0
// The daemon's local page. Every action calls the daemon; nothing is decided here.
// What you see is what you sign: before it asks for a passkey, this page works out the decision's hash from the
// decision object it shows, and the content's digest from the text it shows, and signs only when both match.
import { utcDayEnds, el, decisionHash, sha256hex, makePasskey, approveWithPasskey, unhex, unb64u, short, timeOf, pauseShown } from '/shared/tp.js';

let S = null;               // session: agent, disc, rp_id, credentials
// the session's second secret: given once in the open link's fragment, kept in this origin's own storage, sent with
// every call (round 22 M2). The fragment's secret is used even when storage is blocked (this tab only, then), and a
// tab that finds its secret stale takes the one another tab's fresh link stored (round 23 fix reviewer L6).
let K = '';
const frag = location.hash.match(/^#k=([A-Za-z0-9_-]+)$/);
if (frag) { K = frag[1]; try { history.replaceState(null, '', '/#today'); } catch (_) {} }
try { if (frag) localStorage.setItem('tp_k', frag[1]); else K = localStorage.getItem('tp_k') || ''; } catch (_) {}
function storedK() { try { return localStorage.getItem('tp_k') || ''; } catch (_) { return ''; } }
let view = 'today', arg = null, recFilter = '', lastVerdict = null;
const $ = (id) => document.getElementById(id);

// a day as the owner's computer reads it, not UTC's (round 17 stranger L2)
function localDay(iso) { const d = new Date(iso); if (isNaN(d)) return String(iso).slice(0, 10); const p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; }
async function api(method, path, body, again) {
  const r = await fetch('/api/' + path, { method, credentials: 'same-origin',
    headers: method === 'GET' ? { 'X-CSRF': K } : { 'Content-Type': 'application/json', 'X-CSRF': K },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 403 && !again && storedK() && storedK() !== K) { K = storedK(); return api(method, path, body, true); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || 'Something went wrong.'), { status: r.status });
  return j;
}
function toast(msg, bad) { const t = $('toast'); t.textContent = msg; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => (t.hidden = true), 7000); }
const go = (v, a = null) => { view = v; arg = a; location.hash = v + (a ? '/' + a : ''); render(); };
const money = (x) => 'US$' + Number(x).toFixed(2);
const sameJSON = (a, b) => { if (a === b) return true; if (typeof a !== 'object' || typeof b !== 'object' || !a || !b) return false;
  const ka = Object.keys(a).sort(), kb = Object.keys(b).sort(); return ka.length === kb.length && ka.every((k, i) => k === kb[i] && sameJSON(a[k], b[k])); };

const HEADS = {
  today: ['', 'Today.', 'What the record says.'],
  proposals: ['Changes to the agent', 'Proposals.', 'Only your signature puts them in.'],
  detail: ['', 'Read and decide.', ''],
  record: ['On this computer', 'The record.', 'Kept here, checkable anywhere.'],
  limits: ['The lock', 'Limits.', 'The agent never holds the keys.'],
  phone: ['No account needed', 'Your phone.', 'Approve from anywhere.'],
};
function head(k, extra) {
  const h = HEADS[k]; const d = new Date();
  $('kicker').textContent = k === 'today' ? d.toLocaleDateString('en-AU', { weekday: 'long', day: 'numeric', month: 'short' }).toUpperCase() : (extra || h[0]);
  $('heading').replaceChildren(h[1] + ' ', el('span', { class: 's', text: h[2] }));
}
async function nav() {
  const props = await api('GET', 'proposals'); const waiting = props.filter((p) => p.status === 'waiting' || (p.status === 'accepted' && !p.put_in)).length;
  const items = [['today', 'Today', ''], ['proposals', 'Proposals', waiting ? String(waiting) : ''], ['record', 'Record', ''], ['limits', 'Limits', ''], ['phone', 'Your phone', '']];
  $('nav').replaceChildren(...items.map(([k, label, badge]) => el('button', { type: 'button', class: (view === k || (k === 'proposals' && view === 'detail')) ? 'on' : '', onclick: () => go(k) },
    el('span', { text: label }), el('span', { class: 'badge', text: badge }))));
}
async function chrome() {
  const t = await api('GET', 'today');
  const c = $('chipLatch'); c.textContent = t.unsound ? 'UNSOUND' : t.disc_full ? 'DISC FULL' : t.paused.paused ? 'PAUSED' : 'RUNNING'; c.className = 'chip mono ' + (t.unsound || t.disc_full || t.paused.paused ? 'stop' : 'run');
  $('setupBanner').hidden = t.signing || t.pending > 0;
  $('pendingBanner').hidden = !(t.pending > 0);
  return t;
}
const tile = (k, v, d) => el('div', { class: 'tile' }, el('span', { class: 'k', text: k }), el('span', { class: 'v', text: v }), el('span', { class: 'd', text: d }));

// --------------------------------------------------------------- one decision, shown and signed
// v: {decision, decision_hash, content}. shown: the element whose text the owner reads as the change (its text is
// what the content digest is checked against), or null when the decision names no content (a lift). expect: the
// item, action and target the button the owner pressed means. Signs only if every check passes (pass line 9).
function decisionPanel(v, label, onDone, { shown = null, expect = {}, also = [] } = {}) {
  const d = v.decision; const local = decisionHash(d);
  const checks = [[local === v.decision_hash, 'the decision hash matches'], ...also];
  for (const [k, want] of Object.entries(expect)) checks.push([d[k] === want, `it is ${k} ${want}`]);
  if (shown) checks.push([('sha256:' + sha256hex(shown.textContent)) === d.after_sha256, 'the text shown is the text signed']);
  const same = checks.every(([ok]) => ok);
  const wrap = el('div', { class: 'decide-open', style: 'display:flex;flex-direction:column;gap:12px' });
  const btn = el('button', { type: 'button', class: 'btn go', disabled: !same, onclick: async () => {
    if (!S.credentials.length) return toast('This computer has no passkey that can approve yet (the banner above).', true);
    btn.disabled = true;
    try {
      const approval = await approveWithPasskey(unhex(local), S.rp_id, S.credentials);
      onDone(await api('POST', 'approve', { hash: local, approval }));
    } catch (e) {
      btn.disabled = false;
      if (e.status === 409 || e.status === 410) { toast(e.message); render(); return; }   // look again, calmly
      toast(e.name === 'NotAllowedError' ? 'Signing was cancelled. Nothing changed. If this browser has no passkey for this daemon, make one under Your phone.' : e.message, true);
    }
  } }, label);
  const failed = checks.filter(([ok]) => !ok).map(([, w]) => w);
  wrap.append(
    el('div', { class: 'hashline' }, 'You sign decision ', el('b', { title: local, text: short(local) }), ' · ',
      el('span', { class: same ? 'ok' : 'bad', text: same ? 'this page worked it out from what it shows, and it matches' : 'this page won\'t sign: not true that ' + failed.join(', ') })),
    el('div', { class: 'hashline', text: `${d.action} ${d.item}${d.target ? ' · ' + d.target : ''} · for ${String(d.agent).slice(0, 19)}… · expires ${timeOf(d.expires_at)} UTC` }),
    el('div', { class: 'actions' }, btn, el('span', { style: 'font-size:14px;color:var(--mut)', text: 'Signing asks this computer to confirm it\'s you: Touch ID, your watch, or your password.' })));
  return wrap;
}

// --------------------------------------------------------------- views
async function vToday() {
  head('today'); const t = await chrome(); const props = await api('GET', 'proposals');
  const waiting = props.filter((p) => p.status === 'waiting');
  const asks = t.asks_waiting || []; const dg = t.digest_view || {}; const ak = t.asks || {};
  const net = t.net || {};
  const n = waiting.length + (t.paused.paused ? 1 : 0) + t.to_put_in.length + asks.length + (net.pending ? 1 : 0);
  const askBox = el('div', {});
  return [
    t.unsound ? unsoundNote(t.unsound) : null,
    t.second_approver ? el('div', { class: 'item', style: 'border-color:var(--bronze)' }, el('span', { class: 'tag', style: 'color:var(--bronze)', text: 'BEFORE IT GOES LIVE' }),
      el('span', { class: 'title', text: 'One approver only. Add a second (a passkey on another device, or a phone) so losing this one never locks you out. A standby doesn\'t count: it can\'t approve a change.' }),
      el('button', { type: 'button', class: 'btn solid', onclick: () => go('phone') }, 'Add one')) : null,
    t.tools_problem ? el('div', { class: 'item', style: 'border-color:var(--stop)', 'data-tools-problem': '' }, el('span', { class: 'tag', style: 'color:var(--stop)', text: 'TOOL LIST' }),
      el('span', { class: 'title', text: `The tool list signed can't be read (${t.tools_problem}), so every tool call is refused, and nothing is proposed over it. Sign a list that can.` }),
      el('button', { type: 'button', class: 'btn solid', onclick: () => go('limits') }, 'Look at it')) : null,   // box test B3
    net.problem ? el('div', { class: 'item', style: 'border-color:var(--stop)', 'data-net-problem': '' }, el('span', { class: 'tag', style: 'color:var(--stop)', text: 'ALLOWLIST' }),
      el('span', { class: 'title', text: `The allowlist signed can't be read (${net.problem}), so every connection to an outside host is refused. Sign a list that can.` }),
      el('button', { type: 'button', class: 'btn solid', onclick: () => go('limits') }, 'Look at it')) : null,
    ...(net.warnings || []).map((w) => el('div', { class: 'item', style: 'border-color:var(--bronze)' }, el('span', { class: 'tag', style: 'color:var(--bronze)', text: 'ALLOWLIST' }), el('span', { class: 'title', text: w + '.' }))),
    ...(dg.standby || []).map((x) => el('div', { class: 'item' }, el('span', { class: 'tag', text: 'STANDBY ' + timeOf(x.time) + ' UTC' }),
      el('span', { class: 'title', text: `The standby approver ${x.what} (${x.why}): ${(x.pause || 'the pause').replace(/[.]?$/, '.')}${x.after ? ' ' + x.after : ''}${x.lifted_since ? ' It was lifted since.' : ''}` }),
      x.undo === 'pause' && !t.paused.paused ? el('button', { type: 'button', class: 'btn solid', onclick: async () => { try { await api('POST', 'latch/pause', { reason: 'paused again after the standby lifted it' }); render(); } catch (e) { toast(e.message, true); } } }, 'Pause again') : null)),
    el('div', { class: 'hero' }, el('img', { src: '/img/hill.webp', alt: 'A misty hilltop with a white survey pillar' }), el('div', { class: 'shade' }),
      el('div', { class: 'txt' }, el('span', { class: 'k', style: 'color:var(--acc-l)', text: 'The mark stays put' }),
        el('span', { class: 'big' }, t.disc_full ? `${S.agent} has stopped: its disc is nearly full. ` : t.paused.paused ? `${S.agent} is paused. ` : `${S.agent} is running. `,
          el('span', { text: t.disc_full ? `Every call the agent makes is refused (${t.disc_full[0]} of the ${t.disc_full[1]} files a disc may hold). Export the disc on Record and start the agent on a new one. ` : '' }), el('span', { text: t.paused.paused ? (t.paused.pause_row ? 'Only an approver\'s signature lifts it.' + (t.standby_note ? ' ' + t.standby_note : '') : 'This pause holds in the running daemon only: the record won\'t take a row until it is sound again, and a restart drops it.') : 'The daemon is watching.' })))),
    el('section', { class: 'tiles', 'aria-label': 'Today' },
      tile('Spend today (UTC day)', money(t.spend), (t.waived.some((w) => w.startsWith('day_cents:')) ? `the ${money(t.cap)} day limit is lifted for the rest of the UTC day` : t.unsigned.includes('day_cents') ? `of a ${money(t.cap)} default day limit, not signed yet` : `of a ${money(t.cap)} day limit you signed`) + `; the day ends at ${utcDayEnds()} your time`),
      tile('Model calls (UTC day)', String(t.calls), `of ${t.calls_cap} a day${t.unsigned.includes('day_calls') ? ' (a default, not signed yet)' : ''}`),
      tile('Latch', t.paused.paused ? 'Paused' : 'Open', t.paused.paused ? 'since ' + timeOf(t.paused.since) + ' UTC' : 'pausing needs no signature'),
      tile('Record', 'Signed', t.last_checkpoint ? 'as of ' + timeOf(t.last_checkpoint) + ' UTC' : 'not yet')),
    el('section', { 'aria-label': 'Needs you', style: 'display:flex;flex-direction:column;gap:10px' },
      el('h2', {}, 'Needs you. ', el('span', { class: 's', text: n === 0 ? 'Nothing right now.' : n === 1 ? 'One thing.' : `${n} things.` })),
      el('div', { class: 'list' },
        t.paused.paused ? el('div', { class: 'item' }, el('span', { class: 'tag', style: 'color:var(--stop)', text: 'PAUSED ' + timeOf(t.paused.since) }), el('span', { class: 'title', text: t.paused.reason }),
          el('button', { type: 'button', class: 'btn solid', onclick: () => go('limits') }, 'Look at it')) : null,
        ...t.to_put_in.map((id) => el('div', { class: 'item' }, el('span', { class: 'tag', text: 'ACCEPTED ' + id }), el('span', { class: 'title', text: 'Accepted, not yet put in: one more signature' }),
          el('span', { class: 'st waiting', text: 'to put in' }), el('button', { type: 'button', class: 'btn solid', onclick: () => go('detail', id) }, 'Put it in'))),
        net.pending ? netPendingItem() : null,
        ...asks.map((a) => el('div', { class: 'item' }, el('span', { class: 'tag', text: 'ASKS EVERY TIME' + (a.via === 'broker' ? ' · THROUGH THE BROKER' : a.via === 'hook' ? ' · THROUGH THE HOOK' : a.via === 'egress' ? ' · A CONNECTION' : '') }), el('span', { class: 'title', text: (a.via === 'egress' ? a.target : a.target.split(' to ')[0] + ((a.dests || []).length ? ' to ' + a.dests.join(', ') : '')) + ': the agent is waiting' }),
          a.via === 'egress' ? el('span', { class: 'st', text: 'a connection carries no input to show: allowing it lets this one connection open' }) : (a.input || a.preview) ? el('pre', { class: 'change', text: (a.input ? layOut(a.input) : a.preview).replace(/[\p{Cf}\u180E]/gu, (c) => '\\u' + c.codePointAt(0).toString(16).padStart(4, '0')) }) : el('span', { class: 'st', text: 'its input wasn\'t sent, so you can\'t see it' }),
          el('button', { type: 'button', class: 'btn solid', onclick: () => askBox.replaceChildren(decisionPanel(a, 'Allow once', () => { toast('Allowed, once.'); render(); }, { expect: { item: 'call:' + a.id, target: a.target, action: 'approve' }, also: [[!(a.dests || []).length || a.target.includes('sha256:' + sha256hex((a.salt || '') + '\n' + a.dests.join('\n')).slice(0, 32)), 'the destinations shown are the ones it names'], [!a.input || a.target.includes('input sha256:' + sha256hex((a.salt || '') + '\n' + sha256hex(a.input)).slice(0, 32)), 'the input shown is the one it binds']] })) }, 'Allow once'),
          el('button', { type: 'button', class: 'btn link', onclick: async () => { await api('POST', `asks/${a.id}/decline`, {}); toast('Told the agent no.'); render(); } }, 'No'))),
        ...waiting.map((p) => el('div', { class: 'item' }, el('span', { class: 'tag', text: 'PROPOSAL ' + p.id }), el('span', { class: 'title', text: p.summary ? (p.summary.by === 'agent' ? '“' + p.summary.text + '” (the agent\'s words)' : p.summary.text) : 'A change to ' + p.target }),
          el('span', { class: 'st waiting', text: 'waiting' }), el('button', { type: 'button', class: 'btn solid', onclick: () => go('detail', p.id) }, 'Read and decide')))),
      askBox),
    // the hosts the agent tried that aren't signed: a plain line, not an item to act on now (20 Dec decision)
    net.tried ? el('p', { class: 'lead', 'data-net-tried-line': '' }, `${net.tried} host${net.tried === 1 ? '' : 's'} the agent tried ${net.tried === 1 ? "isn't" : "aren't"} on the allowlist. `,
      el('a', { href: '#limits', onclick: (e) => { e.preventDefault(); go('limits'); setTimeout(() => { const x = document.getElementById('net-tried'); if (x) x.scrollIntoView(); }, 400); } }, 'See them on Limits')) : null,
    ak.week != null ? el('section', { 'aria-label': 'Asked of you', style: 'display:flex;flex-direction:column;gap:6px' },
      el('h2', {}, 'Asked of you. ', el('span', { class: 's', text: `${ak.week} this week, ${ak.pauses} of them pauses; ${ak.pushes_week} pushes${ak.pushes_failed_week ? `; ${ak.pushes_failed_week} tried and didn't land: check this computer can reach the push service` : t.phones_pushing ? '' : t.phones ? ' (no paired phone takes pushes: turn alerts on from the phone)' : ' (no phone takes pushes yet: pair one under Your phone)'}.` })),
      ak.limits_wrong ? el('p', { class: 'bad', text: `More than 3 pauses a week on average (${ak.pauses_avg}, over ${ak.avg_over || 'the last four weeks'}): the limits are wrong for this agent. Its runs suggest: ` +
        (Object.entries(ak.suggest || {}).map(([j, v]) => `${j}: ${money(v.run_cents / 100)}, ${v.run_calls} calls, ${Math.round(v.run_s / 60)} minutes a run`).join('; ') || 'not enough runs yet for the model limits') + '. If tool limits paused it, look at the pause lines and the tool limits. Change them on Limits.' }) : null,
      (dg.skipped || []).length ? el('p', { class: 'lead', text: 'Skipped while paused (not run later): ' + dg.skipped.map((x) => `${x.job} at ${timeOf(x.time)} UTC`).join(', ') + '.' }) : null) : null,
  ];
}

// an allowlist key in its one form: HOST:443 is HOST (round 4 review, L2), as the daemon reads it everywhere
function canonKey(k) { return /:443$/.test(k) && !/^\[[^\]]*$/.test(k.slice(0, -4)) ? k.slice(0, -4) : k; }
function canonHosts(h) { const o = {}; Object.entries(h || {}).forEach(([k, v]) => { o[canonKey(k)] = v; }); return o; }

// One signature for every line the owner ticked (20 Dec decision): the refused hosts ticked on Limits and the lines
// proposed from the command line alike, as the daemon keeps the ticks. Shown line by line before it is signed.
async function netSignTicked(slot) {
  let v; try { v = await api('GET', 'net'); } catch (e) { return toast(e.message, true); }
  const t = v.ticked || { add: [], remove: [] }; const p = v.pending || {};
  if (!t.add.length && !t.remove.length) return toast('Tick the lines you want first.', true);
  const fields = {}; t.add.forEach((k) => { fields[k] = (p.fields || {})[k] || {}; });
  const stay = (p.add || []).filter((k) => !t.add.includes(k)).length + (p.remove || []).filter((k) => !t.remove.includes(k)).length;
  let d; try { d = await api('POST', 'net/change', { add: t.add, remove: t.remove, fields }); } catch (e) { return toast(e.message, true); }
  const pre = el('pre', { class: 'change', text: d.content });
  // sign what is shown (round 11 review, M1): whole lines, key and every setting, against what the change signs
  let same = false;
  try { const got = canonHosts(JSON.parse(d.content).net.hosts); const was = canonHosts((v.net && v.net.hosts) || {});
    same = t.add.every((k) => k in got && canonLine(got[k]) === canonLine(fields[k])) && t.remove.every((k) => !(k in got))
      && Object.keys(was).filter((k) => !t.remove.includes(k)).every((k) => k in got && canonLine(got[k]) === canonLine(was[k]))
      && Object.keys(got).length === Object.keys(was).length + t.add.filter((k) => !(k in was)).length - t.remove.length; } catch (_) {}
  slot.replaceChildren(
    ...(d.warnings || []).map((w) => el('p', { class: 'bad', text: w + '.' })),
    ...(d.notes || []).map((x) => el('p', { class: 'lead', text: 'Note: ' + x + '.' })),
    el('ul', { class: 'changes', 'data-net-sign-lines': '' }, ...t.add.map((k) => el('li', { text: 'add ' + k + ' ' + lineSettings(fields[k]) })), ...t.remove.map((k) => el('li', { text: 'remove ' + k }))),
    // a pending proposal's lines not ticked stay waiting, under Needs you, until the owner drops them (round 9, L3)
    stay ? el('p', { class: 'lead', 'data-net-stay': '', text: `${stay} line${stay === 1 ? '' : 's'} proposed from the command line ${stay === 1 ? "isn't" : "aren't"} ticked, so ${stay === 1 ? 'it stays' : 'they stay'} waiting under Needs you, unsigned, until you tick or drop ${stay === 1 ? 'it' : 'them'}.` }) : null,
    pre, same ? decisionPanel(d, 'Sign this allowlist change', () => { toast('Signed. The allowlist is changed.'); render(); }, { shown: pre, expect: { item: 'change', action: 'approve', target: 'caps' } })
      : el('p', { class: 'bad', text: 'The daemon made a different list from the one ticked, so this page won\'t sign it.' }));
}

// a line's settings, in one form (sorted keys), to compare and to show: every limit and ask (round 11 review, M1)
function canonLine(f) { const o = {}; Object.keys(f || {}).sort().forEach((k) => { o[k] = f[k]; }); return JSON.stringify(o); }
function lineSettings(f) { return Object.keys(f || {}).length ? canonLine(f) : "{} (no limits of its own: the list's limits for every host)"; }

// a tick the daemon keeps (so a reload, or a flood of refusals, never loses it); undone on the page if refused
async function netTick(box, what) {
  try { await api('POST', 'net/tick', { key: box.value, on: box.checked, what }); } catch (e) { box.checked = !box.checked; toast(e.message, true); }
}

// The hosts the agent tried that aren't on its allowlist (20 Dec decision): on Limits, the most recent first, each
// with how many times it was refused and when last, every line unticked until the owner ticks it. Nothing was sent to
// them. A line that can't be signed says why, with no tick; a model's API has its warning.
function netTriedSection(v) {
  const tr = v.tried || { hosts: [] }; const hosts = tr.hosts || []; const ticked = new Set((v.ticked || {}).add || []);
  if (!hosts.length && !tr.more) return null;
  const slot = el('div', { style: 'display:flex;flex-direction:column;gap:8px' });
  const rows = hosts.map((h) => {
    const what = `${h.host}: refused ${h.count} time${h.count === 1 ? '' : 's'}, last ${timeOf(h.last)} UTC`;
    if (h.cant) return el('div', { class: 'item', 'data-net-tried-host': h.host }, el('span', { class: 'tag', text: "CAN'T BE SIGNED" }), el('span', { class: 'title', text: `${what}: ${h.cant}` }));
    if (h.not_offered) return el('div', { class: 'item', 'data-net-tried-host': h.host }, el('span', { class: 'tag', text: "A MODEL'S API" }), el('span', { class: 'title', text: `${what}: ${h.not_offered}` }),
      el('span', { class: 'bad', text: h.warning + '.' }));
    const box = el('input', { type: 'checkbox', value: h.host }); box.checked = ticked.has(h.host);
    box.addEventListener('change', () => netTick(box, 'add'));
    return el('label', { class: 'item', 'data-net-tried-host': h.host }, box, el('span', { class: 'title', text: what }),
      h.warning ? el('span', { class: 'bad', text: h.warning + '.' }) : null);
  });
  return el('section', { id: 'net-tried', 'aria-label': 'Hosts the agent tried', 'data-net-tried': '', style: 'display:flex;flex-direction:column;gap:8px' },
    el('h3', {}, 'Tried, and not on the allowlist. ', el('span', { class: 's', text: `${hosts.length} host${hosts.length === 1 ? '' : 's'}, the most recent first. Each was refused before anything was sent. None is ticked until you tick it; one signature adds every line you tick.` })),
    el('div', { class: 'list' }, ...rows),
    tr.left_this_minute ? el('p', { class: 'lead', 'data-net-tried-minute': '', text: `${tr.left_this_minute} new host${tr.left_this_minute === 1 ? ' was' : 's were'} left off this minute: at most ${tr.new_per_min} new hosts a minute enter this list. Any host can always be typed under it.` }) : null,
    tr.more ? el('p', { class: 'lead', 'data-net-tried-more': '', text: `${tr.more} more host${tr.more === 1 ? ' was' : 's were'} left off this list. The record names, in each run (or day with no run), the first 50 refusals as rows and up to 50 more hosts in its counts; past those a refusal is only counted, so some of these may not be listed anywhere (allowlist import --from-record lists the hosts the record names).` }) : null,
    el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn solid', onclick: () => netSignTicked(slot) }, 'Sign the ticked lines'),
      el('button', { type: 'button', class: 'btn link', onclick: async () => { await api('POST', 'net/tried/clear', {}); toast('Forgotten, but for the ticked ones. They stay on the record.'); render(); } }, 'Forget the unticked')),
    slot);
}

// A list change proposed from the command line (allowlist import --propose, add, remove): kept until the owner signs
// or drops it. Looking opens a fresh decision (one lasts ten minutes), shown line by line before it is signed.
// where a proposed line came from (the import's file and line, or the command line), as the daemon kept it
function netFrom(p, k) {
  const s = (p.sources || {})[k];
  return s && s.length ? ' · from ' + s.join(', ') : ' · from: not said';
}

// an import's lines are suggestions: none starts ticked, only a line the owner typed (round 3 review, M1 and M2).
// One button for each source ticks every line from it, so a long import is a click or two, and never none.
function netPendingItem() {
  const slot = el('div', { style: 'flex-basis:100%;display:flex;flex-direction:column;gap:8px' });
  const open = async () => {
    let v; try { v = await api('GET', 'net'); } catch (e) { return toast(e.message, true); }
    const p = v.pending; if (!p) { toast('Nothing waits now.'); return render(); }
    const typed = new Set(p.typed || []); const origins = p.origins || {};
    const tk = v.ticked || { add: [], remove: [] };
    const line = (what, k) => {
      const box = el('input', { type: 'checkbox', value: k, 'data-what': what });
      box.checked = (tk[what] || []).includes(k);                       // the daemon keeps the ticks (20 Dec decision)
      box.addEventListener('change', () => netTick(box, what));
      const f = what === 'add' && p.fields[k] && Object.keys(p.fields[k]).length ? ' ' + canonLine(p.fields[k]) : '';
      return el('label', { class: 'item', 'data-net-line': k }, box,
        typed.has(k) ? el('span', { class: 'tag', text: 'TYPED BY YOU' }) : null,
        el('span', { class: 'title', text: what + ' ' + k + f + netFrom(p, k) }));
    };
    const lines = [...p.add.map((k) => line('add', k)), ...p.remove.map((k) => line('remove', k))];
    const boxes = lines.map((l) => l.querySelector('input'));
    // grouped by each origin's id (the digest of its whole name), the label only shown: two files never share a button
    // however their names show (round 7 review, L3)
    const bySource = {}; const ids = p.origin_ids || {};
    p.add.forEach((k) => (origins[k] || []).forEach((o, i) => { const id = (ids[k] || [])[i] || 'label:' + o;
      (bySource[id] = bySource[id] || { label: o, ks: [] }).ks.push(k); }));
    const sourceButtons = Object.entries(bySource).map(([id, { label, ks }]) => el('button', { type: 'button', class: 'btn link', 'data-net-source': label, 'data-net-source-id': id, onclick: async () => {
      for (const b of boxes) { if (ks.includes(b.value) && !b.checked) { b.checked = true; await netTick(b, b.dataset.what); } }
    } }, `Tick all ${ks.length} from ${label}`));
    const make = () => netSignTicked(signSlot);           // every ticked line, here and on Limits: one signature
    const signSlot = el('div', { style: 'display:flex;flex-direction:column;gap:8px' });
    slot.replaceChildren(
      el('p', { class: 'lead', text: 'These are suggestions, read from the agent\'s setup or its record: the agent may have written any of them. None is ticked; tick the ones the agent needs.' }),
      ...(p.warnings || []).map((w) => el('p', { class: 'bad', text: w + '.' })),
      ...(p.notes || []).map((x) => el('p', { class: 'lead', text: 'Note: ' + x + '.' })),
      sourceButtons.length ? el('div', { class: 'actions', style: 'flex-wrap:wrap' }, ...sourceButtons) : null,
      el('div', { class: 'list' }, ...lines),
      el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn solid', onclick: make }, 'Sign the ticked lines'),
        el('button', { type: 'button', class: 'btn link', onclick: async () => { await api('POST', 'net/pending/clear', {}); toast('Dropped. Nothing was signed.'); render(); } }, 'Drop it')),
      signSlot);
  };
  return el('div', { class: 'item', style: 'flex-wrap:wrap', 'data-net-pending': '' }, el('span', { class: 'tag', text: 'ALLOWLIST CHANGE PROPOSED' }),
    el('span', { class: 'title', text: 'An allowlist change was proposed from the command line (allowlist import or add): read each line, tick the ones you want, then sign once.' }),
    el('button', { type: 'button', class: 'btn solid', onclick: open }, 'Look and sign'), slot);
}

// The allowlist on Limits (D24): the hosts signed, today's counts, the limits held by default, the warnings.
async function netSection(caps, unsigned) {
  let v; try { v = await api('GET', 'net'); } catch (e) { v = {}; }
  const n = v.net !== undefined ? v.net : caps.net; const used = (v.today && v.today.used) || {};   // each key in its one form
  const rows = n && typeof n.hosts === 'object' ? Object.entries(n.hosts) : [];
  const lim = Object.assign({}, v.defaults || {}, (n && n.limits) || {});
  return el('section', { 'aria-label': 'Allowlist', style: 'display:flex;flex-direction:column;gap:8px' },
    el('h2', {}, 'Allowlist. ', el('span', { class: 's', text: !n ? 'No list signed: the agent reaches no outside host. trigpoint-daemon allowlist import proposes one from its setup.' : v.problem ? `The list signed can't be read (${v.problem}): every connection is refused.` : `${rows.length} host${rows.length === 1 ? '' : 's'}. Every connection is on the record: where, when and how much, never what.` })),
    ...(v.warnings || []).map((w) => el('p', { class: 'bad', text: w + '.' })),
    netTriedSection(v),
    // what was refused while the allowlist's state can't be read, by reason and host (round 7 review, L2)
    v.unreadable ? el('p', { class: 'lead', 'data-net-unreadable': '', text: 'Refused since ' + v.unreadable.since + ': ' + Object.entries(v.unreadable.by_why || {}).map(([w, c]) => `${w} ${c}`).join(' · ') + '. By host: ' + Object.entries(v.unreadable.hosts || {}).map(([h, c]) => `${h} ${c}`).join(' · ') + (v.unreadable.hosts_beyond ? ` · and ${v.unreadable.hosts_beyond}${v.unreadable.hosts_beyond_at_least ? ' or more' : ''} other host${v.unreadable.hosts_beyond === 1 ? '' : 's'}` : '') + '.' }) : null,
    rows.length ? el('div', { class: 'list' }, ...rows.map(([k, e]) => { const u = used[k] || {}; return el('div', { class: 'item' },
      el('span', { class: 'tag', text: k + (e.ask ? ' · ASKS EVERY TIME' : '') }),
      el('span', { class: 'title', text: `today: ${u.conns || 0} connection${u.conns === 1 ? '' : 's'}, ${u.up || 0} bytes up, ${u.down || 0} down` + (e.up_bytes_day != null ? ` · up to ${e.up_bytes_day} up a day` : '') + (e.down_bytes_day != null ? ` · ${e.down_bytes_day} down a day` : '') + (e.conns_day != null ? ` · ${e.conns_day} connections a day` : '') })); })) : null,
    n ? el('p', { class: 'lead', text: 'For every host together: ' + Object.entries(lim).map(([k, x]) => `${k} ${x}${(unsigned || []).includes('net.limits.' + k) ? ' (a default, not signed yet)' : ''}`).join(' · ') + '. Change them under "Every limit (edit as JSON)", in net.' }) : null,
    netTypeHost(n));
}

// a host the owner types: its own, so it is the change (one signature), with any warning shown before it is signed
function netTypeHost(n) {
  const input = el('input', { type: 'text', placeholder: 'HOST or HOST:PORT', 'aria-label': 'A host to add', spellcheck: 'false', autocomplete: 'off' });
  const slot = el('div', { style: 'display:flex;flex-direction:column;gap:8px' });
  const go = async () => {
    const k = canonKey(input.value.trim().toLowerCase());
    if (!k) return toast('Type a host first.', true);
    let d; try { d = await api('POST', 'net/change', { add: [k], typed: [k] }); } catch (e) { return toast(e.message, true); }
    const pre = el('pre', { class: 'change', text: d.content });
    let same = false;
    try { const got = canonHosts(JSON.parse(d.content).net.hosts); const was = (n && n.hosts) || {}; same = k in got && Object.keys(was).every((x) => x in got) && Object.keys(got).length === Object.keys(was).length + (k in was ? 0 : 1); } catch (_) {}
    slot.replaceChildren(...(d.warnings || []).map((w) => el('p', { class: 'bad', text: w + '.' })), pre,
      same ? decisionPanel(d, `Sign: add ${k} to the allowlist`, () => { toast('Added.'); render(); }, { shown: pre, expect: { item: 'change', action: 'approve', target: 'caps' } })
        : el('p', { class: 'bad', text: 'The daemon made a different list from the one typed, so this page won\'t sign it.' }));
  };
  return el('div', { 'data-net-type': '', style: 'display:flex;flex-direction:column;gap:8px' },
    el('div', { class: 'actions' }, input, el('button', { type: 'button', class: 'btn solid', onclick: go }, 'Add this host (one signature)')), slot);
}

// An ask's input laid out as sent: indented by its own characters, never parsed into numbers and printed again, so a
// big integer, 1.0 or a repeated key reads exactly as the agent sent it (round 23 generalist M2). Only valid JSON is
// laid out (whitespace outside its strings means nothing); anything else is shown as sent.
function layOut(t) {
  try { JSON.parse(t); } catch (e) { return t; }
  let out = '', ind = 0, inStr = false, esc = false;
  const nl = () => '\n' + ' '.repeat(Math.min(ind, 32));   // indented 32 deep at most (round 24 fix reviewer L4)
  for (const ch of t) {
    if (inStr) { out += ch; if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue; }
    if (ch === '"') { inStr = true; out += ch; } else if (ch === '{' || ch === '[') { ind++; out += ch + nl(); } else if (ch === '}' || ch === ']') { ind = Math.max(0, ind - 1); out += nl() + ch; } else if (ch === ',') { out += ch + nl(); } else if (ch === ':') { out += ': '; } else if (!' \n\r\t'.includes(ch)) { out += ch; }
  }
  return out.replace(/\{\n[ \n]*\}/g, '{}').replace(/\[\n[ \n]*\]/g, '[]');
}

// One changed limit, with the number in force on each side: an unset limit is held by the daemon's default, named as
// such, so a limit removed never reads as gone (round 6 stranger M3).
// a list is named as a list; for a job's models an empty one isn't a missing one ([] lets no model run, unset any)
// (round 24 fix reviewer M1)
function changeLine(c) {
  const side = (v, d) => (v != null ? (Array.isArray(v) ? (v.length ? JSON.stringify(v) : '[] (an empty list; a job\'s models: [] lets no model run)') : typeof v === 'object' ? (Object.keys(v).length ? JSON.stringify(v) : 'an empty block (present, every number in it at its default)') : String(v)) : d != null ? `${d} (the daemon's default, not signed)` : 'not set');
  return `${c.what}: ${side(c.now, c.now_default)} → ${side(c.after, c.after_default)}`;
}

// The place isn't as the daemon left it (its checker fails, or rows it wrote are gone): said plainly, with what to do
// (round 6 M1; never "fails its checker" when it passes: round 23 fix reviewer L3).
function unsoundNote(why) {
  return el('div', { class: 'item', style: 'border-color:var(--stop)' }, el('span', { class: 'tag', style: 'color:var(--stop)', text: 'THE RECORD NEEDS YOU' }),
    el('span', { class: 'title', text: `The place isn't as the daemon left it: ${why}. Every model call is refused, and nothing more is signed. Put the place back from your last export, or stop the daemon and check it with trigpoint-verify; once it checks out again, the daemon takes it.` }));
}

async function vProposals() {
  head('proposals'); await chrome(); const props = await api('GET', 'proposals');
  return [el('p', { class: 'lead', text: 'A proposal is a change to the agent: a paper, or its limits. Only an approver\'s signature puts it in, and a decline is signed too, so the record shows who said no.' }),
    props.length ? el('div', { class: 'list' }, ...props.slice().reverse().map((p) => el('div', { class: 'item' }, el('span', { class: 'tag', text: `${p.id} · ${p.target}` }),
      el('span', { class: 'title', text: (p.summary ? (p.summary.by === 'agent' ? '“' + p.summary.text + '” · ' : p.summary.text + ' · ') : '') + 'proposed ' + localDay(p.proposed_at) }),
      el('span', { class: 'st ' + p.status, text: p.status === 'accepted' && !p.put_in ? 'accepted, to put in' : p.status }), el('button', { type: 'button', class: 'btn solid', onclick: () => go('detail', p.id) }, 'Open'))))
      : el('p', { class: 'lead', text: 'Nothing waiting.' })];
}

const CLASSES = {};          // per proposal, what the owner says each new tool is, before signing (round 8 stranger M3)
async function vDetail(id) {
  await chrome(); const p = await api('GET', 'proposals/' + id + (CLASSES[id] ? '?classes=' + encodeURIComponent(JSON.stringify(CLASSES[id])) : '')); head('detail', 'PROPOSAL ' + p.id);
  const shownPre = el('pre', { class: 'change', text: p.status === 'waiting' ? p.content : p.text });
  const box = el('section', { class: 'detail', 'aria-label': 'Proposal' });
  const top = [
    el('button', { type: 'button', class: 'btn link', style: 'align-self:flex-start', onclick: () => go('proposals') }, '← All proposals'),
    el('div', { class: 'chips' }, el('span', { class: 'chip mono', text: 'CHANGE TO ' + p.target }),
      p.status === 'waiting' ? el('span', { class: 'chip mono', style: 'border-color:var(--bronze);color:var(--bronze)', text: 'NEEDS YOUR SIGNATURE' }) : el('span', { class: 'chip mono', text: p.status.toUpperCase() })),
    p.summary ? el('p', { class: 'lead', text: (p.summary.by === 'agent' ? 'In the agent\'s words (not what you sign; the exact change is below): ' : '') + p.summary.text }) : null,
    el('div', {}, el('div', { class: 'lbl', text: p.by_daemon ? (p.tools_wanted ? 'THE TOOLS THE DAEMON PROPOSES, FROM THE CALLS IT REFUSED' : 'THE LIMITS THE DAEMON PROPOSES, FROM THE JOB\'S RUNS') : 'THE PROPOSAL, AS WRITTEN' }), shownPre),
  ];
  if ((p.tools_wanted || []).length) top.push(el('ul', { class: 'changes' }, ...p.tools_wanted.map((w) => el('li', { text: `${w.tool}${w.to ? ' to ' + w.to + ' (named in the proposal as ' + w.digest + ')' : ' with no place named: putting it in lets it run naming none (asking you first where the tool has an ask list)'}` }))));
  if (p.status === 'declined') top.push(el('p', { class: 'lead', text: `Declined: ${p.reason}. ${p.line || ''}` }));
  box.append(...top);
  if (p.cant_carry_out) box.append(el('p', { class: 'bad', text: p.cant_carry_out }));
  // a no to the daemon's tools proposal rests a week: said where the owner says it (round 26 fix reviewer L6)
  const rests = (p.tools_wanted || []).length ? el('p', { class: 'rec', text: 'What you say no to here, declining it or closing it with nothing put in, isn\'t proposed to you again for a week.' }) : null;
  if (rests && p.status === 'waiting') box.append(rests);
  if (p.can_close || (p.status === 'accepted' && p.paper_now !== undefined)) {
    if (rests && p.carry_out) box.append(rests);
    box.append(el('button', { type: 'button', class: 'btn link', style: 'align-self:flex-start', onclick: async () => {
      try { await api('POST', `proposals/${p.id}/close`, {}); toast('Closed with nothing put in. It\'s on the record.'); render(); } catch (e) { toast(e.message, true); }
    } }, p.carry_out ? 'Close it without putting these limits in' : p.can_close ? 'Close it: nothing to put in' : 'Close it without changing the paper'));
  }
  if (p.status === 'accepted' && p.paper_now !== undefined) {
    // an accepted paper: the owner writes the paper as it will be (the proposal's text need not be the paper)
    const name = p.target.slice(6);
    const ta = el('textarea', { class: 'paper-edit', rows: '14', 'aria-label': `${name} as it will be`, oninput: (e) => e.target.setAttribute('data-dirty', '') });
    ta.value = p.paper_now == null ? '' : p.paper_now;
    const slot = el('div', {});
    box.append(el('p', { class: 'lead', text: `You accepted this. Now write ${name} as it will be, with the proposal put in, and sign that. What you sign is exactly the text below it.` }),
      el('div', { class: 'lbl', text: `${name.toUpperCase()} AS IT WILL BE (STARTS AS IT IS NOW)` }), ta,
      el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn solid', onclick: async () => {
        try {
          const v = await api('POST', `proposals/${p.id}/carry`, { content: ta.value });
          const pre = el('pre', { class: 'change', text: v.content });
          slot.replaceChildren(el('ul', { class: 'changes' }, ...v.changes.map((c) => el('li', { text: c.what }))), pre,
            decisionPanel(v, 'Put this paper in', () => { toast('Paper changed with your signature.'); render(); },
              { shown: pre, expect: { item: 'change', action: 'approve', target: p.target } }));
        } catch (e) { toast(e.message, true); }
      } }, 'Show the change to sign')), slot);
  }
  if (p.carry_out && (p.tools_added || []).length) {
    // each new tool's class, the owner's to say: a send until they say it only reads
    box.append(el('p', { class: 'lead', text: 'What each new tool does. A send counts toward the send limits; a read never does. The change below follows what you pick.' }),
      ...p.tools_added.map(([sv, n, cls]) => { const sel = el('select', { 'aria-label': `What ${sv}/${n} does` }, ...['read', 'write', 'send', 'delete'].map((c) => el('option', { value: c, text: c })));
        sel.value = cls || 'send'; sel.onchange = () => { CLASSES[id] = { ...(CLASSES[id] || {}), [`${sv}/${n}`]: sel.value }; render(); };
        return el('div', { class: 'devrow' }, el('span', { class: 'mono', text: `${sv}/${n}` }), sel); }));
  }
  if (p.carry_out) {
    // accepted limits: the change that puts them in, with every number it changes, signed the same way
    const co = p.carry_out;
    const coPre = el('pre', { class: 'change', text: co.content });
    box.append(el('p', { class: 'lead', text: 'You accepted these limits. Signing the change below puts them in. This is what changes:' }),
      el('ul', { class: 'changes' }, ...(p.changes.length ? p.changes.map((c) => el('li', { text: changeLine(c) })) : [el('li', { text: 'nothing: the limits in force are these already' })])),
      el('div', { class: 'lbl', text: 'THE LIMITS AS THEY WILL BE' }), coPre,
      decisionPanel(co, 'Put these limits in', () => { toast('Limits changed with your signature.'); render(); },
        { shown: coPre, expect: { item: 'change', action: 'approve', target: 'caps' } }));
  }
  if (p.status === 'waiting') {
    const done = (word) => (out) => {
      box.replaceChildren(...top, el('div', { class: 'done' + (word === 'Declined' ? ' dec' : '') }, el('span', { class: 'big ok', text: `${word}. It's on the record.` }),
        el('span', { class: 'hashline', text: `${out.log} row ${out.seq} · decision ${short(out.hash)} · checkable from the exported disc alone` })));
      nav();
      // then the change that carries it out: unless the owner is already at it (a change event drew it first), which
      // a second drawing would wipe, the paper they are writing and the decision they are about to sign with it
      if (word === 'Accepted') setTimeout(() => render({ unasked: true }), 800);
    };
    const accept = decisionPanel(p, 'Accept', done('Accepted'), { shown: shownPre, expect: { item: 'proposal:' + p.id, action: 'approve' } });
    const declineBtn = el('button', { type: 'button', class: 'btn ghost', style: 'align-self:flex-start', onclick: () => showDecline() }, 'Decline instead');
    box.append(accept, declineBtn);
    function showDecline() {
      let reason = 'line';
      const R = [['line', 'Crosses a line'], ['rubric', 'Fails the rubric'], ['not-reached', 'Source not reached'], ['style', 'Style'], ['other', 'Other']];
      const row = el('div', { class: 'reasons' }); const line = el('input', { class: 'line', maxlength: '280', placeholder: 'A line for later proposals (optional)', 'aria-label': 'A line for later proposals', oninput: () => slot.replaceChildren() });
      const slot = el('div', {});
      // another reason, or another line, takes away the decline shown: only the one shown with them is signed (stranger L13)
      const paint = () => row.replaceChildren(...R.map(([k, l]) => el('button', { type: 'button', class: reason === k ? 'on' : '', onclick: () => { reason = k; slot.replaceChildren(); paint(); } }, l)));
      paint();
      const form = el('div', { style: 'display:flex;flex-direction:column;gap:12px' }, el('div', { class: 'lbl', text: 'WHY NOT? THE AGENT READS THIS' }), row, line,
        el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn solid', onclick: async () => {
          try {
            const dv = await api('POST', `proposals/${p.id}/decline`, { reason, line: line.value });
            const why = el('p', { class: 'lead', text: `Decline: ${dv.decision.reason}. ${dv.decision.line || ''}` });
            slot.replaceChildren(why, decisionPanel(dv, 'Sign the decline', done('Declined'), { shown: shownPre, expect: { item: 'proposal:' + p.id, action: 'decline' } }));
          }
          catch (e) { toast(e.message, true); }
        } }, 'Show the decline to sign'), el('button', { type: 'button', class: 'btn link', onclick: () => render() }, 'Cancel')), slot);
      accept.replaceWith(form); declineBtn.remove();
    }
  }
  return [box];
}

async function vRecord() {
  head('record'); await chrome(); const rows = await api('GET', 'record' + (recFilter ? '?kind=' + recFilter : ''));
  const out = el('div', {});
  const showVerdict = (v) => out.replaceChildren(el('div', { class: 'verdict' + (v.failures.length || v.lifts_failing.length ? ' broken' : '') },
    el('img', { src: '/img/disc.webp', alt: 'The bronze Trigpoint disc' }),
    el('div', { style: 'flex:1 1 320px;min-width:0' }, el('div', { class: 'w', text: v.verdict }),
      el('p', { text: v.failures.length ? v.failures.join(' · ') : v.lifts_failing.length ? `The disc's own checker finds every row and checkpoint checks out, but ${v.lifts_failing.length} of ${v.lifts} lift${v.lifts === 1 ? '' : 's'} fail (daemon rows ${v.lifts_failing.join(', ')}).` : `Every row, checkpoint and approval checks out, by the disc's own checker. ${v.lifts} signed lift${v.lifts === 1 ? '' : 's'}, keep${v.lifts === 1 ? '' : 's'} and allowed call${v.lifts === 1 ? '' : 's'} checked, and every one checks out. ${v.verdict === 'unanchored' ? 'Unanchored: here the checker reads the owner key from the disc itself. Checked elsewhere with your owner key\'s verifier (trigpoint-verify --owner), it reads consistent-unwitnessed until a witness holds a copy.' : ''} "Witnessed" needs a witness that holds a copy.` }))));
  if (lastVerdict) showVerdict(lastVerdict);
  const kinds = [['', 'All'], ['accept', 'Accepted'], ['decline', 'Declined'], ['change', 'Changes'], ['roles', 'Approvers'], ['pause', 'Pauses'], ['lift', 'Lifts'], ['kept', 'Kept'], ['held', 'Held'], ['call', 'Asked calls allowed'], ['ask-answered', 'Asks answered'], ['tool', 'Tool calls'], ['run', 'Runs'], ['skipped', 'Skipped'], ['refused', 'Refused']];   // every row kind (round 14 stranger L6)
  return [
    el('div', { class: 'actions' },
      el('button', { type: 'button', class: 'btn solid', onclick: async () => { lastVerdict = await api('POST', 'record/check', {}); showVerdict(lastVerdict); } }, 'Check the record'),
      el('button', { type: 'button', class: 'btn ghost', onclick: async () => { const r = await api('POST', 'disc/export', {}); toast('Disc exported to ' + r.path); } }, 'Export the disc'),
      el('span', { style: 'font-size:14px;color:var(--mut)', text: 'Kept on this computer. Nothing is sent to Trigpoint.' })),
    out,
    el('div', { class: 'filters' }, ...kinds.map(([k, l]) => el('button', { type: 'button', class: recFilter === k ? 'on' : '', onclick: () => { recFilter = k; render(); } }, l))),
    el('div', { class: 'tablewrap' }, el('table', {}, el('thead', {}, el('tr', {}, ...['TIME (UTC)', 'LOG', 'WHAT', 'DECISION'].map((h) => el('th', { text: h })))),
      el('tbody', {}, ...rows.map((r) => el('tr', {}, el('td', { class: 't', text: r.t.slice(5, 10) + ' ' + r.t.slice(11, 19) }), el('td', { text: `${r.log} ${r.seq}` }),
        el('td', { style: 'color:var(--mut)', text: r.detail || '' }), el('td', { class: 'mono', text: r.decision_hash ? short(r.decision_hash.replace('sha256:', '')) : '' })))))),
  ];
}

async function vLimits() {
  head('limits'); const t = await chrome(); const { caps, unsigned, jobs_seen: seen = [], owner_tz: ownerTz, standby_keys: standbyKeys = 0, defaults = {}, suggest_ask: suggestAsk = [], standby_problem: standbyProblem = null, tools_problem: toolsProblem = null, case_notes: caseNotes = [], repo_read_notes: repoReadNotes = [], ask_notes: askNotes = [], shape_notes: shapeNotes = [], canon_notes: canonNotes = [] } = await api('GET', 'limits'); const paused = t.paused.paused;
  const unsig = (k) => (unsigned.includes(k) ? ' · a default, not signed yet' : '');
  const slot = el('div', {});
  const btn = el('button', { type: 'button', class: 'btn ' + (paused ? 'go' : 'stop'), onclick: async () => {
    if (paused && t.unsound) return toast('The place isn\'t sound, so nothing can be lifted until it\'s sound again.', true);
    btn.disabled = true;
    try {
      if (!paused) { await api('POST', 'latch/pause', { reason: 'from the local page' }); toast('Paused. No signature needed for that.'); render(); return; }
      const lv = await api('GET', 'latch/lift');
      // what is shown comes from the pause row the lift names, checked against its digest (round 3 L6)
      const ps = pauseShown(lv);
      slot.replaceChildren(el('p', { class: 'lead', text: ps.ok ? `Paused since ${timeOf(ps.since)} UTC: ${ps.reason}` : 'The pause shown isn\'t the one this lift names.' }),
        ps.ok && ps.waives ? el('p', { class: 'lead', text: `Lifting it lets ${S.agent} go past the ${ps.waives.limit} limit for the rest of this ${ps.waives.period}, unless you sign new limits first: then the new ones hold at once. To change the limit itself, edit the limits above.` }) : null,
        ps.ok && ps.ended ? el('p', { class: 'lead', text: `The run this pause belongs to has ended, so lifting it waives nothing: ${S.agent} goes on, and the limit stays as signed.` }) : null,
        ps.ok && !ps.waives && !ps.ended && /^paused: the /.test(ps.reason) ? el('p', { class: 'lead', text: `Lifting it lets ${S.agent} go on, but this limit isn't lifted: the same thing pauses it again. To let it through, change the limit above.` }) : null,
        decisionPanel(lv, 'Sign the lift', () => { toast('Pause lifted with your signature. It\'s on the record.'); render(); }, { expect: { item: 'lift', action: 'approve', target: 'latch' }, also: [[ps.ok, 'the pause shown is the one the lift names']] }));
    } catch (e) { toast(e.message, true); btn.disabled = false; }
  } }, paused ? 'Lift the pause (needs a signature)' : 'Pause now');
  // the owner's own "keep paused", signed: a standby approver then leaves this pause to the owner (round 7 M4)
  const keepBtn = paused && t.paused.pause_row && !t.kept_by_owner ? el('button', { type: 'button', class: 'btn ghost', onclick: async () => {
    try {
      const kv = await api('GET', 'latch/keep'); const ps = pauseShown(kv);
      slot.replaceChildren(el('p', { class: 'lead', text: 'Keeping it paused, signed: a standby approver leaves this pause to you.' }),
        decisionPanel(kv, 'Sign: keep it paused', () => { toast('Kept paused, with your signature.'); render(); }, { expect: { item: 'keep', action: 'approve', target: 'latch' }, also: [[ps.ok, 'the pause shown is the one this names']] }));
    } catch (e) { toast(e.message, true); }
  } }, 'Keep it paused (signed)') : null;
  const inputs = {};
  const field = (k, label, val, step) => { inputs[k] = el('input', { class: 'line', type: 'number', min: '0', step, value: String(val), 'aria-label': label }); return el('label', { style: 'display:flex;flex-direction:column;gap:4px' }, el('span', { class: 'k', text: label }), inputs[k]); };
  const capSlot = el('div', {});
  const changeBtn = el('button', { type: 'button', class: 'btn solid', onclick: () => changeLimits() }, 'Change limits');
  const form = el('div', { style: 'display:flex;flex-wrap:wrap;gap:14px;align-items:flex-end' },
    field('day', 'Day limit (US$)', caps.day_cents / 100, '0.01'), field('month', 'Month limit (US$)', caps.month_cents / 100, '0.01'),
    field('reply', 'Reply limit (tokens)', caps.reply_tokens, '1'), field('calls', 'Calls a day', caps.day_calls, '1'),
    changeBtn);
  async function changeLimits() {
    {
      if (Object.values(inputs).some((i) => i.value.trim() === '')) { capSlot.replaceChildren(); return toast('Fill in every limit: an empty one would be signed as 0.', true); }
      // dollars to whole cents, and nothing rounded silently: 2.505 is refused, not made 251 (stranger L13)
      for (const [k, v] of [['day', inputs.day.value], ['month', inputs.month.value]]) if (!/^\d+(\.\d{1,2})?$/.test(String(v).trim())) return toast(`The ${k} limit is dollars and cents, like 5 or 2.50.`, true);
      const want = { ...caps, day_cents: Math.round(+inputs.day.value * 100), month_cents: Math.round(+inputs.month.value * 100), reply_tokens: Math.round(+inputs.reply.value), day_calls: Math.round(+inputs.calls.value) };
      try {
        const v = await api('POST', 'limits', { caps: want });
        // what is shown is the daemon's own bytes for the new limits, and they must be the limits asked for
        const pre = el('pre', { class: 'change', text: v.content });
        let asked = false; try { asked = sameJSON(JSON.parse(v.content), want); } catch (_) {}
        capSlot.replaceChildren(el('ul', { class: 'changes' }, ...(v.changes || []).map((c) => el('li', { text: changeLine(c) }))), pre, asked ? decisionPanel(v, 'Sign these limits', () => { toast('Limits changed with your signature.'); render(); }, { shown: pre, expect: { item: 'change', action: 'approve', target: 'caps' } })
          : el('p', { class: 'bad', text: 'The daemon made different limits from the ones asked for, so this page won\'t sign them.' }));
      }
      catch (e) { capSlot.replaceChildren(); toast(e.message, true); }
    }
  }
  // every job: those the limits name, and those that have run under learning limits without being named (stranger L8)
  const jobs = [...Object.entries(caps.jobs || {}), ...seen.filter((j) => !(caps.jobs || {})[j]).map((j) => [j, {}])];
  return [t.unsound ? unsoundNote(t.unsound) : null, el('p', { class: 'lead', text: 'The lock. These limits live in the disc and change only with your signature. Pausing never needs one.' }),
    unsigned.includes('day_cents') ? el('div', { class: 'actions' }, el('span', { text: 'Pick a day limit to start with:' }),
      ...[200, 500].map((c) => el('button', { type: 'button', class: 'btn ghost', onclick: () => { inputs.day.value = (c / 100).toFixed(2); changeBtn.click(); } }, money(c / 100) + ' a day'))) : null,
    el('div', { class: 'tiles two' }, tile('Day limit', money(caps.day_cents / 100), `${money(t.spend)} spent today${unsig('day_cents')}`), tile('Month limit', money(caps.month_cents / 100), 'all jobs' + unsig('month_cents')),
      tile('Reply limit', String(caps.reply_tokens), 'output tokens in one reply' + unsig('reply_tokens')), tile('Calls a day', String(caps.day_calls), `${t.calls} so far${unsig('day_calls')}`)),
    el('div', { class: 'list' }, ...(jobs.length ? jobs.map(([j, c]) => el('div', { class: 'item' }, el('span', { class: 'tag', text: 'JOB ' + j }),
      el('span', { class: 'title', text: (c.run_cents != null || c.run_calls != null || c.run_s != null)
        ? `${c.run_cents != null ? money(c.run_cents / 100) : 'US$1.00 (not set)'} · ${c.run_calls != null ? c.run_calls : '200 (not set)'} calls · ${c.run_s != null ? c.run_s : '3600 (not set)'} s a run`
        : 'learning: US$1 · 200 calls · 1 hour a run' }),
      el('span', { class: 'st', text: (c.models || ['any model']).join(', ') }))) : [el('span', { style: 'color:var(--mut)', text: 'No jobs yet. A new job runs under learning limits, and after five runs the daemon proposes its own.' })])),
    form, capSlot, allLimits(caps), await netSection(caps, unsigned), toolsSection(caps, unsigned, ownerTz, standbyKeys, defaults, suggestAsk, standbyProblem, toolsProblem, caseNotes, repoReadNotes, canonNotes, askNotes, shapeNotes),
    el('div', { class: 'latchrow' }, el('div', { style: 'flex:1 1 320px;display:flex;flex-direction:column;gap:4px' },
      el('span', { class: 'big', text: paused ? (t.paused.reason.startsWith('paused') ? t.paused.reason : `Paused. ${t.paused.reason}`) : `${S.agent} is running.` }),
      el('span', { style: 'font-size:14px;color:var(--mut)', text: 'Anyone at this computer can pause. Only an approver\'s signature lifts a pause.' + (t.kept_by_owner ? ' You signed to keep this one: a standby leaves it to you.' : t.held_by_hand ? ' Paused by hand on top of the limits\' pause: a standby leaves it for a person.' : '') })), btn, keepBtn), slot];
}

// The tool list and the standby's rules (D17, D22): what the agent may call, where, and what asks every time. The page
// suggests "ask every time" for what can't be undone or speaks for the owner (paying, deleting, sending), and never
// switches it on: one tap shows the change, and a signature makes it (round 7 stranger M6).
// askNotes and shapeNotes are passed in (J20: the J19 page read askNotes from the caller's scope, which isn't this one)
function toolsSection(caps, unsigned, ownerTz, standbyKeys, defaults = {}, suggestAsk = [], standbyProblem = null, toolsProblem = null, caseNotes = [], repoReadNotes = [], canonNotes = [], askNotes = [], shapeNotes = []) {
  const t = caps.tools; const slot = el('div', {});
  // the daemon's list: deleting, sending, and tools that act where their input doesn't say (round 19 hook L9)
  const suggest = new Set(suggestAsk.map(([sv, n]) => sv + '/' + n));
  const rows = [];
  for (const [sv, tl] of Object.entries((t && typeof t.servers === 'object' && t.servers) || {})) for (const [n, e] of Object.entries(tl && typeof tl === 'object' ? tl : {})) if (e && typeof e === 'object') rows.push([sv, n, e]);   // a list signed past the page in a shape it can't read shows what it can (r25 L2)
  const mark = async (sv, n) => {
    const want = JSON.parse(JSON.stringify(caps)); want.tools.servers[sv][n].ask = 1;
    try {
      const v = await api('POST', 'limits', { caps: want }); const pre = el('pre', { class: 'change', text: v.content });
      let asked = false; try { asked = sameJSON(JSON.parse(v.content), want); } catch (_) {}
      slot.replaceChildren(el('ul', { class: 'changes' }, ...(v.changes || []).map((c) => el('li', { text: changeLine(c) }))), pre,
        asked ? decisionPanel(v, 'Sign: ask me every time', () => { toast('Marked: it asks you every time now.'); render(); }, { shown: pre, expect: { item: 'change', action: 'approve', target: 'caps' } }) : el('p', { class: 'bad', text: 'The daemon made different limits from the ones asked for, so this page won\'t sign them.' }));
    } catch (e) { toast(e.message, true); }
  };
  const tl = (unsigned || []).filter((k) => k.startsWith('tools.limits.')).map((k) => k.slice(13));
  return el('section', { 'aria-label': 'Tools', style: 'display:flex;flex-direction:column;gap:8px' },
    el('h2', {}, 'Tools. ', el('span', { class: 's', text: t ? `${rows.length} on the list. A call off it is refused and recorded, and the run's refusals come to you as one proposal.` : 'No tool list yet: the agent\'s first run gathers what it reaches for, and the daemon proposes the list in one go.' })),
    rows.length ? el('div', { class: 'list' }, ...rows.map(([sv, n, e]) => el('div', { class: 'item' },
      el('span', { class: 'tag', text: `${sv}/${n} · ${e.class}${e.outside ? ' · reads outside content' : ''}` }),
      el('span', { class: 'title', text: e.class === 'pay' ? 'refused on every call: paying is never allowed in this version' : (e.any ? 'reads anywhere' + (Array.isArray(e.to) && e.to.length ? ' (and to ' + e.to.join(', ') + ')' : '') : Array.isArray(e.to) && e.to.length ? 'to ' + e.to.join(', ') + (e.none ? ', or naming no place' : '') : 'no destination') + (e.ask === 1 ? ' · asks you every time' : Array.isArray(e.ask) && e.ask.length ? ' · asks you for ' + e.ask.join(', ') + (e.none || !(Array.isArray(e.to) && e.to.length) ? ', and for a call naming no place' : '') : '') }),
      e.ask !== 1 && suggest.has(sv + '/' + n) ? el('button', { type: 'button', class: 'btn link', onclick: () => mark(sv, n) }, 'Suggested: ask me every time') : null))) : null,
    tl.length ? el('p', { class: 'lead', text: 'Tool limits held by the daemon\'s defaults, not signed yet: ' + tl.map((k) => defaults['tools.limits.' + k] != null ? `${k} ${defaults['tools.limits.' + k]}` : k).join(', ') + '.' }) : null,
    caps.standby && !standbyKeys ? el('p', { class: 'bad', text: 'Hand-over rules are signed, but no standby approver is added yet, so nothing steps in: every pause waits for you (trigpoint-daemon add-standby).' }) : null,
    !caps.standby && standbyKeys ? el('p', { class: 'bad', text: 'A standby approver is added, but no hand-over rules are signed, so it never acts: every pause waits for you. Sign a standby block in the limits to say when it may step in.' }) : null,
    toolsProblem ? el('p', { class: 'bad', text: `The tool list signed can't be read (${toolsProblem}), so every tool call is refused, and nothing is proposed over it. Sign a list that can.` }) : null,   // round 26 fix reviewer L5
    ...canonLines(canonNotes).map((line, i, all) => el('p', { class: i === all.length - 1 ? 'lead' : 'bad', 'data-canon-note': '', text: line })),   // J8 low FR-L3
    ...caseLines(caseNotes).map((line, i, all) => el('p', { class: i === all.length - 1 ? 'lead' : 'bad', 'data-case-note': '', text: line })),   // J5 item 6
    ...repoReadLines(repoReadNotes).map((line, i, all) => el('p', { class: i === all.length - 1 ? 'lead' : 'bad', 'data-repo-read-note': '', text: line })),   // J6 item 1
    ...askLines(askNotes).map((line) => el('p', { class: 'lead', 'data-ask-note': '', text: line })),   // J19 item 1
    ...shapeLines(shapeNotes).map((line) => el('p', { class: 'lead', 'data-shape-note': '', text: line })),   // J20 item 1
    caps.standby && standbyProblem ? el('p', { class: 'bad', text: `The hand-over rules signed aren't ones the daemon can read (${standbyProblem}), so the standby never acts: every pause waits for you.` }) : null,
    caps.standby && standbyKeys && !standbyProblem ? el('p', { class: 'lead', text: 'A standby approver steps in ' + [caps.standby.quiet_from != null ? `in quiet hours (${String(Math.floor(caps.standby.quiet_from / 60)).padStart(2, '0')}:${String(caps.standby.quiet_from % 60).padStart(2, '0')} to ${String(Math.floor(caps.standby.quiet_to / 60)).padStart(2, '0')}:${String(caps.standby.quiet_to % 60).padStart(2, '0')} ${caps.standby.tz || 'UTC'})` : null, `after ${caps.standby.wait_min ?? 60} minute${(caps.standby.wait_min ?? 60) === 1 ? '' : 's'} unanswered`, (caps.standby.urgent_jobs || []).length ? `after ${caps.standby.urgent_min ?? 10} minutes for ${caps.standby.urgent_jobs.join(', ')}` : null].filter(Boolean).join(', or ') + ' (whichever comes first): it may lift a pause for a minute\'s burst of tool calls once in its period (a run, or a day with no run open; a calls_per_min you signed), and the agent then carries on to the end of that run (or day); it keeps every other pause for you. It does nothing else.' }) : null,
    slot);
}

// signed entries whose meaning changed when a GitHub repo's trailing .git and / began to name the repo itself (J7 item
// 1): the words `trigpoint-daemon status` uses (cli.canon_lines)
function canonLines(notes) {
  const ok = (notes || []).filter((n) => Array.isArray(n) && n.length === 5 && n.every((x) => typeof x === 'string'));
  if (!ok.length) return [];
  return ['Since joint review J7 a GitHub repo\'s trailing .git and a trailing / name the repo itself: these signed entries now mean the place after the arrow: ' + ok.map(([s, t, f, d, now]) => `${s}/${t} ${f} ${d} -> ${now}`).join('; '),
    'Re-sign the tool list if you meant otherwise; nothing was changed without your signature.'];
}

// signed entries whose GitHub path is now compared in its letter case (J5 item 6): what they admit or ask for now, in
// the words `trigpoint-daemon status` uses (cli.case_lines); the list itself is never changed without a signature
function caseLines(notes) {
  const ok = (notes || []).filter((n) => Array.isArray(n) && n.length === 4 && n.every((x) => typeof x === 'string'));
  const admit = ok.filter(([, , f]) => f === 'to' || f === 'any').map(([s, t, f, d]) => `${s}/${t} ${f} ${d}`);
  const out = [];
  if (admit.length) out.push('The path inside a GitHub repo is compared in its letter case: these signed entries admit their path only as written (Docs/ isn\'t docs/; for a list signed before joint review J4, that changed what they meant): ' + admit.join('; '));
  if (out.length) out.push('Re-sign the tool list if you meant every case (name each case, or the folder above it); nothing was changed without your signature.');
  return out;
}

// signed entries of GitHub's reads judged at the repo that name a path inside it (J6 item 1): a to entry so admits
// none of these calls, an ask entry so asks for every call to that repo; the words `trigpoint-daemon status` uses
// (cli.repo_read_lines)
function repoReadLines(notes) {
  const ok = (notes || []).filter((n) => Array.isArray(n) && n.length === 4 && n.every((x) => typeof x === 'string'));
  const admit = ok.filter(([, , f]) => f === 'to').map(([s, t, , d]) => `${s}/${t} to ${d}`);
  const out = [];
  if (admit.length) out.push('These tools are judged at the repo (their calls name the repo, not a path in it), so these to entries, which name a path inside a repo (or every path in it, with /*), admit none of their calls; only the repo (or a pattern above it) does: ' + admit.join('; '));
  if (out.length) out.push('Re-sign the tool list to say what you mean; nothing was changed without your signature.');
  return out;
}

// for each signed ask entry naming a place inside a repo, which of its tool's calls it catches (J19 item 1); the
// words `trigpoint-daemon status` uses (cli.ask_lines)
const ASK_KINDS = {
  path: 'asks for a call at that path or above it, the path as written, in its letter case (Docs/ isn\'t docs/; the tool is judged at the path it names)',
  reaching: 'asks for every call of the tool to that repo (the tool can reach paths its call doesn\'t name)',
  none: 'catches no call of the tool (it is judged at the repo and reaches no path it doesn\'t name): name the repo to ask for every call',
  unknown: 'asks for a call of the tool judged at that repo or wider (until the pinned map is known, every tool counts as reaching paths its call doesn\'t name), and for a call judged at a path the entry names or a folder above it; this entry asks for no call judged at another path. Which of these the tool\'s calls are is known once the broker starts: it tells the daemon its pinned maps when it starts and after each pin',
  unmatched: 'asks for a call of the tool judged at that repo or wider (every tool counts as reaching paths its call doesn\'t name), and for a call judged at a path the entry names or a folder above it; this entry asks for no call judged at another path. Which of these the tool\'s calls are isn\'t known until the broker\'s map in /opt/trigpoint-broker/maps is the one it pinned and the daemon can read it',
  unpinned: 'the broker\'s pin for this server doesn\'t match, so the broker refuses every call of the tool until the owner pins it again (trigpoint-broker pin); which calls this entry catches is said here once it matches',
  unlisted: 'the broker\'s pinned map doesn\'t name this tool, so the broker refuses its calls; through the hook a call judged at that repo or wider asks (a tool the map doesn\'t mark counts as reaching), and so does one judged at a path the entry names or a folder above it',
};
// to/any entries inside a repo of tools whose shape isn't known yet, or that the pinned map doesn't name (J20 item 1):
// the words `trigpoint-daemon status` uses (cli.shape_lines)
function shapeLines(notes) {
  const ok = (notes || []).filter((n) => Array.isArray(n) && n.length === 5 && n.every((x) => typeof x === 'string'));
  const pick = (w) => ok.filter((n) => n[4] === w).map(([s, t, f, d]) => `${s}/${t} ${f} ${d}`);
  const out = [];
  const unknown = pick('unknown'); const unmatched = pick('unmatched'); const unlisted = pick('unlisted'); const unpinned = pick('unpinned');
  if (unknown.length) out.push('these entries name a place inside a repo, and where these tools\' calls are judged isn\'t known yet (it is once the broker starts: it tells the daemon its pinned maps when it starts and after each pin): each admits a call judged at a path inside it, the path as written in its letter case, and none judged at the repo: ' + unknown.join('; '));
  if (unmatched.length) out.push('these entries name a place inside a repo, and where these tools\' calls are judged isn\'t known until the broker\'s map in /opt/trigpoint-broker/maps is the one it pinned and the daemon can read it: each admits a call judged at a path inside it, the path as written in its letter case, and none judged at the repo: ' + unmatched.join('; '));
  if (unpinned.length) out.push('the broker\'s pin for these tools\' server doesn\'t match, so the broker refuses their calls until the owner pins it again; what these entries admit is said here once it matches: ' + unpinned.join('; '));
  if (unlisted.length) out.push('the broker\'s pinned map doesn\'t name these tools, so the broker refuses their calls; through the hook each entry admits a call judged at a path inside it, as written, and none judged at the repo: ' + unlisted.join('; '));
  return out;
}
function askLines(notes) {
  return (notes || []).filter((n) => Array.isArray(n) && n.length === 4 && n.every((x) => typeof x === 'string') && Object.prototype.hasOwnProperty.call(ASK_KINDS, n[3]))
    .map(([s, t, d, k]) => `${s}/${t} ask ${d}: ${ASK_KINDS[k]}`);
}

// Every limit, as JSON: a job's models and run limits, runs_only, call_hold_cents. What is signed is exactly the text
// the daemon makes from it, shown with each number that changes (D12: change the limit).
function allLimits(caps) {
  const ta = el('textarea', { class: 'paper-edit', rows: '12', 'aria-label': 'Every limit, as JSON', oninput: (e) => e.target.setAttribute('data-dirty', '') });
  ta.value = JSON.stringify(caps, null, 2);
  const slot = el('div', {});
  return el('details', {}, el('summary', { text: 'Every limit: jobs, models, run limits, runs_only (edit as JSON)' }),
    el('div', { style: 'display:flex;flex-direction:column;gap:12px;margin-top:12px' }, ta,
      el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn solid', onclick: async () => {
        let want; try { want = JSON.parse(ta.value); } catch (e) { return toast('That isn\'t JSON: ' + e.message, true); }
        try {
          const v = await api('POST', 'limits', { caps: want });
          const pre = el('pre', { class: 'change', text: v.content });
          let asked = false; try { asked = sameJSON(JSON.parse(v.content), want); } catch (_) {}
          slot.replaceChildren(el('ul', { class: 'changes' }, ...(v.changes || []).map((c) => el('li', { text: changeLine(c) }))), pre,
            asked ? decisionPanel(v, 'Sign these limits', () => { toast('Limits changed with your signature.'); render(); }, { shown: pre, expect: { item: 'change', action: 'approve', target: 'caps' } })
              : el('p', { class: 'bad', text: 'The daemon made different limits from the ones asked for, so this page won\'t sign them.' }));
        } catch (e) { slot.replaceChildren(); toast(e.message, true); }
      } }, 'Show the change to sign')), slot));
}

let pairTimer = null;
// the hour of the day's one push (D18): proposals wait for it; a pause or an ask-every-time call pushes at once
function digestRow() {
  const row = el('div', { class: 'devrow' });
  api('GET', 'digest').then((d) => {
    const sel = el('select', { 'aria-label': 'Hour of the daily push' }, ...Array.from({ length: 24 }, (_, h) => el('option', { value: String(h), text: String(h).padStart(2, '0') + ':00' })));
    sel.value = String(d.settings.hour);
    sel.onchange = async () => { try { await api('POST', 'digest', { hour: Number(sel.value), tz: d.settings.tz || Intl.DateTimeFormat().resolvedOptions().timeZone }); toast('The daily push comes at ' + sel.value.padStart(2, '0') + ':00, ' + (d.settings.tz || Intl.DateTimeFormat().resolvedOptions().timeZone) + '.'); } catch (e) { toast(e.message, true); } };
    row.replaceChildren(el('span', { text: 'One push a day, for what can wait, at ' }), sel, el('span', { text: ' ' + (d.settings.tz || 'this computer\'s time') + '.' }), el('span', { style: 'color:var(--mut)', text: ' A pause, and a call marked ask every time, push at once.' }));
  }).catch(() => {});
  return row;
}

async function vPhone() {
  head('phone'); await chrome(); const devs = await api('GET', 'devices'); const ap = await api('GET', 'approvers');
  const qrBox = el('div', { class: 'qr', role: 'img', 'aria-label': 'Pairing code for your phone' }, el('span', { class: 'lbl', text: 'Press Pair to make a code' }));
  const side = el('div', { style: 'flex:1 1 320px;min-width:0;display:flex;flex-direction:column;gap:12px;max-width:540px' });
  const status = el('div', {});
  const pairBtn = el('button', { type: 'button', class: 'btn solid', style: 'align-self:flex-start', onclick: startPair }, 'Pair a phone');
  side.append(el('h2', { text: 'Approve from your phone' }),
    el('ol', {}, el('li', { text: 'Point your phone\'s camera at the code.' }), el('li', { text: 'Check the six digits match on both screens.' }),
      el('li', { text: 'Approve the new key with your owner key. Until then the phone gets alerts but can\'t approve.' })),
    el('p', { style: 'margin:0;font-size:14px;color:var(--mut)', text: 'Alerts and proposals travel as sealed envelopes through a small relay. The relay can\'t open them.' }),
    pairBtn, status, digestRow(),
    el('button', { type: 'button', class: 'btn link', style: 'align-self:flex-start', onclick: () => setupSigning() }, 'Make a passkey in this browser (a new browser, or one that lost its passkey)'),
    el('div', { class: 'devices' }, el('span', { class: 'k', style: 'color:var(--mut)', text: 'Paired' }),
      ...(devs.length ? devs.map((d) => el('div', { class: 'devrow' }, el('span', { text: `${d.name} · paired ${localDay(d.paired)} · ${d.state === 'approver' ? 'can approve' : d.state === 'pending' ? 'waiting for your owner key' : 'not an approver now: pair it again to approve from it'}` }),
        el('button', { type: 'button', class: 'btn link', onclick: async () => { let r; try { r = await api('DELETE', 'devices/' + d.id); } catch (e) { return toast(e.message, true); } toast(d.name + ' unpaired. ' + (r.decision_file ? 'Removing its key from the approvers needs your owner key: the decision file is ' + r.decision_file : r.withdrawn ? 'Its key was still waiting for your owner key; that is withdrawn, so it can never approve.' : 'It had no key to remove.')); render(); } }, 'Unpair'))) : [el('span', { style: 'color:var(--mut)', text: 'No phone yet.' })])),
    pendingList(ap.pending, ap.removing, ap.state),
    el('div', { class: 'devices' }, el('span', { class: 'k', style: 'color:var(--mut)', text: 'Approvers' }),
      ...ap.approvers.map((a) => el('div', { class: 'devrow' }, el('span', { text: `${a.label} · ${a.kind}` }),
        el('button', { type: 'button', class: 'btn link', onclick: async () => { try { const r = await api('POST', `approvers/${encodeURIComponent(a.fingerprint)}/remove`, {}); toast('Removing it needs your owner key: ' + r.decision_file); } catch (e) { toast(e.message, true); } } }, 'Remove')))));
  async function startPair() {
    pairBtn.disabled = true; const pr = await api('POST', 'pair/start', {});
    const q = window.qrcode(0, 'M'); q.addData(pr.url); q.make();
    qrBox.innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
    status.replaceChildren(el('p', { style: 'margin:0;font-size:14px;color:var(--mut)' }, 'Waiting for your phone. Or ',
      el('a', { href: pr.url, target: '_blank', rel: 'noopener', text: 'open the phone page in this browser' }), '.'),
      pr.local_only ? el('p', { class: 'bad', text: 'This daemon serves the phone page and the relay itself, on this computer, so a phone can\'t reach this code. A real phone needs the deployed relay: start the daemon with --relay, --phone-base, --phone-origin and --phone-rp-id (README, "A real phone").' }) : null);
    clearInterval(pairTimer);
    pairTimer = setInterval(async () => {
      if (view !== 'phone') return clearInterval(pairTimer);
      const st = await api('GET', 'pair/' + pr.pairing);
      if (st.state === 'code') {
        clearInterval(pairTimer);
        status.replaceChildren(el('div', { class: 'lbl', text: `CODE FROM ${st.device.toUpperCase()}` }), el('div', { class: 'code', text: st.code.slice(0, 3) + ' ' + st.code.slice(3) }),
          el('p', { style: 'margin:0;color:var(--mut)', text: 'Does your phone show the same six digits?' }),
          el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn go', onclick: async () => { await api('POST', `pair/${pr.pairing}/confirm`, { match: true }); toast('Paired. Now approve its key with your owner key.'); render(); } }, 'They match'),
            el('button', { type: 'button', class: 'btn ghost', onclick: async () => { await api('POST', `pair/${pr.pairing}/confirm`, { match: false }); toast('Stopped. Nothing was paired.', true); render(); } }, 'They don\'t')));
      } else if (st.state === 'failed') { clearInterval(pairTimer); status.replaceChildren(el('p', { class: 'bad', text: 'Pairing stopped: ' + (st.why || 'unknown') })); pairBtn.disabled = false; }
    }, 1000);
  }
  return [el('section', { class: 'phone', 'aria-label': 'Phone' }, qrBox, side)];
}

function pendingList(pending, removing = [], state = '') {
  if (!pending.length && !removing.length) return null;
  return el('div', { class: 'devices' }, el('span', { class: 'k', style: 'color:var(--bronze)', text: 'Waiting for your owner key' }),
    el('p', { style: 'margin:0;font-size:14px;color:var(--mut)', text: 'Your owner key stays on its own machine. For each one: copy the decision file there, approve it with the owner key, and bring the approval back. Each file is good for an hour; `trigpoint-daemon approvers --state STATE` writes fresh ones.' }),
    ...removing.map((rm) => { const f = (rm.decision_file || 'remove.decision.json').split('/').pop(); const a = f.replace(/\.decision\.json$/, '.approval.json');
      return el('div', { style: 'display:flex;flex-direction:column;gap:4px' }, el('span', { text: `Removing ${(rm.labels || rm.remove).join('; ')} from the approvers` }),
      el('span', { class: 'k', text: '1. Copy to the owner key\'s machine' }), el('code', { class: 'mono small', text: rm.decision_file || '(run trigpoint-daemon approvers for a fresh file)' }),
      el('span', { class: 'k', text: `2. There, check it, then approve it before ${timeOf(rm.expires_at)} UTC` }), el('code', { class: 'mono small', text: `trigpoint-daemon check-decision ${f}` }),
      el('code', { class: 'mono small', text: `trigpoint-disc approve ${f} --key owner.key --out ${a}` }),
      el('span', { class: 'k', text: '3. Bring the approval back, and record it here' }), el('code', { class: 'mono small', text: `trigpoint-daemon owner-approval ${a} --state ${state}` }),
      el('button', { type: 'button', class: 'btn link', style: 'align-self:flex-start', onclick: async () => { try { await api('POST', `approvers/removing/${rm.decision_hash}/withdraw`, {}); toast('Withdrawn: nothing is removed.'); render(); } catch (e) { toast(e.message, true); } } }, 'Withdraw this removal')); }),
    ...pending.map((p) => el('div', { style: 'display:flex;flex-direction:column;gap:4px' }, el('span', { text: `${p.label} (${p.surface}) · key ${p.fingerprint.slice(7, 19)} · decision ${(p.decision_hash || '').slice(0, 12)}` }),
      el('span', { class: 'k', text: '1. Copy to the owner key\'s machine' }), el('code', { class: 'mono small', text: p.decision_file }),
      el('span', { class: 'k', text: '2. There, check what it adds, then approve it' }), el('code', { class: 'mono small', text: `trigpoint-daemon check-decision ${p.id}.decision.json` }), el('code', { class: 'mono small', text: `trigpoint-disc approve ${p.id}.decision.json --key owner.key --out ${p.id}.approval.json` }),
      el('span', { class: 'k', text: '3. Bring the approval back, and record it here' }), el('code', { class: 'mono small', text: `trigpoint-daemon owner-approval ${p.id}.approval.json --state ${p.state}` }))));
}

// --------------------------------------------------------------- frame
// the owner isn't in the middle of something the page would wipe by drawing it again: a decision open to sign, a
// decline's reasons, a paper being written, a field with the cursor in it, a pairing code
function quiet() { return !document.querySelector('.decide-open, .reasons, .paper-edit[data-dirty]') && !(document.activeElement && ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName)) && !document.querySelector('.qr svg'); }
// the last click: a drawing the page wasn't asked for (a change event, the paper after Accept) never lands over what a
// click since began (a lift to sign, a decline's reasons), and a drawing that a newer one overtook never lands at all.
// The owner's own drawing (a view they went to) is never overtaken by one they didn't ask for: while it is on its way,
// an unasked drawing doesn't start. render says what became of it: 'drawn', 'failed', 'overtaken' (a newer drawing is
// on its way) or 'dropped' (not drawn, so the change event's redraw tries again once the owner is idle; delta review
// L-3)
let lastClick = 0, drawn = 0, asking = 0;
document.addEventListener('click', () => { lastClick = Date.now(); }, true);
async function render({ unasked = false } = {}) {
  if (unasked && asking) return 'dropped';           // the owner's own drawing is on its way: never discarded by this one
  const mine = ++drawn, started = Date.now();
  if (!unasked) asking = mine;
  try {
    const v = view === 'detail' ? await vDetail(arg) : await ({ today: vToday, proposals: vProposals, record: vRecord, limits: vLimits, phone: vPhone }[view] || vToday)();
    if (mine !== drawn) return 'overtaken';           // a newer drawing is on its way: never an older page over it
    if (unasked && (!quiet() || lastClick > started)) { await nav(); await chrome(); return 'dropped'; }
    $('view').replaceChildren(...v.filter(Boolean)); await nav();
    return 'drawn';
  } catch (e) { toast(e.message, true); return 'failed'; } finally { if (asking === mine) asking = 0; }
}
async function setupSigning() {
  try {
    const st = await api('POST', 'mac/register/start', {});
    const c = await makePasskey({ challenge: unb64u(st.challenge), rpId: st.rp.id, rpName: st.rp.name, userId: unb64u(st.user.id), userName: st.user.name, displayName: st.user.displayName });
    const out = await api('POST', 'mac/register/finish', { ceremony: st.ceremony, attestationObject: c.attestationObject, clientDataJSON: c.clientDataJSON, label: 'This computer, ' + localDay(new Date().toISOString()) });
    S = await api('GET', 'session');
    toast('Passkey made, key ' + out.fingerprint.slice(7, 15) + '. It can approve once your owner key adds it: see Your phone.');
    render();
  } catch (e) { toast(e.name === 'NotAllowedError' ? 'Setup was cancelled.' : e.message, true); }
}
async function boot() {
  let r = await fetch('/api/session', { credentials: 'same-origin', headers: { 'X-CSRF': K } });
  if (r.status === 403 && storedK() && storedK() !== K) { K = storedK(); r = await fetch('/api/session', { credentials: 'same-origin', headers: { 'X-CSRF': K } }); }
  if (r.status === 403) { document.body.textContent = 'Open this page with a fresh link: trigpoint-daemon open --state STATE'; return; }
  if (!r.ok) { location.reload(); return; }
  S = await r.json();
  $('agentName').textContent = S.agent; $('discFp').textContent = 'disc ' + S.disc;
  $('setupMac').onclick = setupSigning;
  $('pendingGo').onclick = () => go('phone');
  const [v, a] = (location.hash.slice(1) || 'today').split('/'); view = v; arg = a || null;
  const es = new EventSource('/events');
  let pending = null;
  // on any change: the session again (a passkey the owner key just added can sign at once), then the view, unless
  // the owner is in the middle of something on it (quiet)
  // nor in the moment after a click: what the click fetches (a lift to sign, the change to sign) would land in a page
  // drawn again under it, and never be seen; the drawing waits for the click to settle, and if the owner clicked while
  // it was being made (render's unasked), or their own drawing was on its way, it is tried again once they are idle
  // (delta review L-3)
  const later = async () => {
    if (Date.now() - lastClick < 1500) { clearTimeout(pending); pending = setTimeout(later, 1500); return; }
    try { S = await api('GET', 'session'); } catch (_) {}
    if (!quiet()) { nav(); chrome(); return; }
    if (await render({ unasked: true }) === 'dropped') { clearTimeout(pending); pending = setTimeout(later, 1500); }
  };
  es.addEventListener('changed', () => { clearTimeout(pending); pending = setTimeout(later, 300); });
  render();
}
window.addEventListener('hashchange', () => { const [v, a] = (location.hash.slice(1) || 'today').split('/'); if (v !== view || (a || null) !== arg) { view = v; arg = a || null; render(); } });
boot();
