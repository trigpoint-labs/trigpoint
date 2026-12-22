// SPDX-License-Identifier: Apache-2.0
// The phone page. It only ever talks to the relay. Everything it shows arrived sealed from the owner's
// computer, and everything it sends goes back sealed to it. Approvals are passkey assertions whose
// challenge is the decision hash this page worked out itself from what it shows.
import { el, decisionHash, sha256hex, makePasskey, approveWithPasskey, unhex, b64u, unb64u, short, timeOf, pauseShown } from '/shared/tp.js';
import { newX25519, seal, openEnvelope, ed, sha256, randomBytes, te } from '/shared/envelope.js';

const $ = (id) => document.getElementById(id);
const KEY = 'trigpoint.phone.v1';
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
let P = load();                         // pairing state on this phone
let status = null, items = [], more = 0, digest = null, screen = 'home', cur = null, waitingResult = null, sentAt = 0, asked = null;

function load() { try { return JSON.parse(localStorage.getItem(KEY)) || null; } catch (_) { return null; } }
function save() { try { localStorage.setItem(KEY, JSON.stringify(P)); } catch (_) {} }
const mailboxOf = (edPub) => b64u(sha256(edPub).slice(0, 16));
// The six digits come from both keys and both sides' random values. The computer committed to its value in the QR
// before this phone chose its own, and reveals it only after this phone has sent its key: a QR swapped in the middle
// can't be ground to match (one try in a million, and a failed pairing shows).
const sixDigits = (dx, px, nd, np) => { const h = sha256(cat(te.encode('trigpoint-code'), dx, px, nd, np)); let n = 0n; for (const b of h.slice(0, 8)) n = (n << 8n) | BigInt(b); return String(n % 1000000n).padStart(6, '0'); };
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

function offline(on) { $('offline').hidden = !on || !P || !P.paired; }   // never above "unpaired" (round 6 stranger L10)
async function drop(mailbox, msg) {
  // every message is signed with this phone's own key, sent at pairing: only this phone speaks as itself
  const nonce = b64u(randomBytes(12));
  const m = JSON.stringify({ ...msg, ts: Math.floor(Date.now() / 1000), nonce });
  const sig = b64u(ed.sign(te.encode('trigpoint-phone-v1\n' + m), unb64u(P.edSk)));
  const env = seal(unb64u(P.daemonX), te.encode(JSON.stringify({ m, sig })));
  try {
    let r = await fetch('/relay/m/' + mailbox, { method: 'PUT', body: JSON.stringify(env) });
    for (let i = 0; i < 3 && r.status === 429; i++) {      // busy: try again, a little later each time
      await new Promise((s) => setTimeout(s, 1500 * (i + 1)));
      r = await fetch('/relay/m/' + mailbox, { method: 'PUT', body: JSON.stringify(env) });
    }
    offline(!r.ok);
    if (r.ok && msg.type !== 'sync.request' && msg.type !== 'push.subscribe') asked = nonce;   // the answer we wait for
    return r.ok;
  } catch (_) { offline(true); return false; }
}
function signed(method, arg) {
  const ts = Math.floor(Date.now() / 1000); const sk = unb64u(P.edSk);
  return { 'X-TP-Key': P.edPk, 'X-TP-Ts': String(ts), 'X-TP-Sig': b64u(ed.sign(te.encode(`${method} /m/${P.mailbox} ${arg} ${ts}`), sk)) };
}
async function collectLoop() {
  while (P && P.mailbox) {
    try {
      const r = await fetch(`/relay/m/${P.mailbox}?after=${P.after || 0}&wait=20`, { headers: signed('GET', String(P.after || 0)) });
      if (!r.ok) { offline(true); await new Promise((s) => setTimeout(s, 3000)); continue; }
      offline(false); const j = await r.json();
      for (const it of j.items) {
        try { const m = fromDaemon(JSON.parse(new TextDecoder().decode(openEnvelope(unb64u(P.xSk), it.env)))); if (m) handle(m); } catch (e) { console.warn('envelope did not open', e); }
        P.after = it.seq;
      }
      if (j.items.length) { save(); fetch(`/relay/m/${P.mailbox}/${P.after}`, { method: 'DELETE', headers: signed('DELETE', String(P.after)) }).catch(() => {}); }
    } catch (_) { offline(true); await new Promise((s) => setTimeout(s, 3000)); }
  }
}
// Everything from the computer is signed with the key whose mailbox the QR named: only the computer speaks as itself.
function fromDaemon(outer) {
  if (!outer || typeof outer.m !== 'string' || typeof outer.pub !== 'string' || typeof outer.sig !== 'string') return null;
  const pub = unb64u(outer.pub);
  if (mailboxOf(pub) !== P.daemonMailbox) return null;
  if (!ed.verify(unb64u(outer.sig), te.encode('trigpoint-daemon-v1\n' + outer.m), pub)) return null;
  const m = JSON.parse(outer.m);
  if (!m || typeof m !== 'object') return null;
  // each message from the computer carries a number that only grows: an old one sent again is dropped (RT-M4)
  if (typeof m.seq !== 'number' || m.seq <= (P.lastSeq || 0)) return null;
  P.lastSeq = m.seq; save();
  return m;
}
function handle(m) {
  if (m.type === 'pair.reveal' && P && !P.paired && !P.code) {
    const nd = unb64u(m.nd || '');
    if (nd.length === 16 && same(sha256(cat(te.encode('trigpoint-commit'), unb64u(P.daemonX), nd)), unb64u(P.commit))) { P.code = sixDigits(unb64u(P.daemonX), unb64u(P.xPk), nd, unb64u(P.np)); save(); }
    else { P = null; save(); screen = 'failed'; }
  }
  else if (m.type === 'pair.done') { P.paired = true; P.agent = m.agent || P.agent; P.approver = m.approver === true; P.vapid = m.vapid || null; save(); screen = 'home'; subscribePush(true); }
  else if (m.type === 'pair.failed') { P = null; save(); screen = 'failed'; }
  else if (m.type === 'sync') { status = m.status; items = m.items; more = m.more || 0; digest = m.digest || null; try { if (navigator.setAppBadge) navigator.setAppBadge(items.length + more); } catch (e) { /* no badge here */ } P.approverState = m.approver_state || (m.approver ? 'approver' : 'pending'); P.pushOn = m.push === true; if (P.approver !== m.approver) { P.approver = !!m.approver; } save(); }
  else if (m.type === 'decision.view') { if (cur && cur.id === m.id && m.re === asked) { cur = Object.assign({}, cur, { declineView: m }); screen = 'decline-sign'; } }
  else if (m.type === 'alert.pause') { if ('Notification' in window && Notification.permission === 'granted' && document.hidden) new Notification(`${P.agent}: something needs you`); }
  else if (m.type === 'pair.unpaired') { P = null; save(); screen = 'unpaired'; offline(false); }
  else if (m.type === 'decision.result' && m.code === 'unpaired') { P = null; save(); screen = 'unpaired'; offline(false); }
  else if (m.type === 'decision.result') {
    if (m.re !== asked || screen !== 'sent') return;    // the answer to what this phone just sent, and nothing else (RT-M4)
    asked = null; clearTimeout(waitingResult); waitingResult = null; screen = 'done'; cur = Object.assign({}, cur, { result: m });
  }
  render();
}

// ----------------------------------------------------------------- pairing
async function pair(frag) {
  const daemonX = unb64u(frag.get('k')); const name = frag.get('n') || 'your agent'; const commit = unb64u(frag.get('c') || '');
  if (commit.length !== 32) throw new Error('That code is from an older daemon. Make a new one.');
  const x = newX25519(); const edSk = randomBytes(32); const edPk = ed.getPublicKey(edSk); const np = randomBytes(16);
  const challenge = sha256(cat(te.encode('trigpoint-pair'), daemonX, x.pk, np, commit));
  const deviceName = /iPhone/.test(navigator.userAgent) ? 'iPhone' : /Android/.test(navigator.userAgent) ? 'Android phone' : 'This browser';
  const cred = await makePasskey({ challenge, rpId: location.hostname, rpName: 'Trigpoint', userId: randomBytes(16), userName: `${name} approver`, displayName: `Approves for ${name}` });
  P = { daemonMailbox: frag.get('m'), daemonX: b64u(daemonX), agent: name, xSk: b64u(x.sk), xPk: b64u(x.pk), edSk: b64u(edSk), edPk: b64u(edPk),
        mailbox: mailboxOf(edPk), credId: cred.id, after: 0, paired: false, code: null, np: b64u(np), commit: b64u(commit) };
  save();
  const ok = await drop(P.daemonMailbox, { type: 'pair.hello', x25519: P.xPk, ed25519: P.edPk, np: P.np, mailbox: P.mailbox, attestationObject: cred.attestationObject, clientDataJSON: cred.clientDataJSON, name: deviceName });
  if (!ok) throw new Error("Couldn't reach your computer. Try again in a moment.");
  history.replaceState(null, '', '/phone/');
  screen = 'code'; render(); collectLoop();
  if ('Notification' in window && Notification.permission === 'default') Notification.requestPermission().catch(() => {});
}

// A push only ever says that something needs you (the same fixed text every time). The computer sends it; the
// subscription goes to it sealed, never to the relay.
// Tried on pairing, on every load once allowed, and from the Turn on alerts button: whether it took is what the
// computer says back, never assumed (round 17 stranger M1).
async function subscribePush(ask) {
  try {
    if (!P || !P.vapid || !('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return false;
    if (Notification.permission === 'default' && ask) await Notification.requestPermission();
    if (Notification.permission !== 'granted') return false;
    const reg = await navigator.serviceWorker.ready;
    const sub = (await reg.pushManager.getSubscription()) || await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64u(P.vapid) });
    const ok = await drop(P.daemonMailbox, { type: 'push.subscribe', subscription: sub.toJSON() });
    if (ok) drop(P.daemonMailbox, { type: 'sync.request' });
    return ok;
  } catch (_) { return false; }
}
// Why this phone gets no alerts, and whether a tap can fix it here.
function pushOff() {
  if (P.pushOn) return null;
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window))
    return { why: /iPhone|iPad/.test(navigator.userAgent) ? 'This phone gets no alerts: on an iPhone they reach only the page added to the home screen. Add it there, open it from the home screen, and pair from there.' : 'This phone gets no alerts: this browser can\'t take them.', can: false };
  if (!P.vapid) return { why: 'This phone gets no alerts: your computer didn\'t send the key alerts need. Unpair and pair again.', can: false };
  if (Notification.permission === 'denied') return { why: 'This phone gets no alerts: notifications are blocked for this page. Allow them in the browser\'s settings, then turn alerts on.', can: true };
  return { why: 'This phone gets no alerts yet.', can: true };
}

// ----------------------------------------------------------------- actions
// What each button may sign: a proposal's approval, its decline, or the lift of the pause in force.
function expected(item) {
  const d = item.decision || {};
  if (item.kind === 'alert') return d.item === 'lift' && d.action === 'approve' && d.target === 'latch';
  if (item.kind === 'keep') return d.item === 'keep' && d.action === 'approve' && d.target === 'latch';
  // an ask: the destinations shown are the ones whose digest the decision names (round 8 reader L10)
  if (item.kind === 'ask') return d.item === 'call:' + item.id && d.action === 'approve' && d.target === item.target &&
    (!(item.dests || []).length || d.target.includes('sha256:' + sha256hex((item.salt || '') + '\n' + item.dests.join('\n')).slice(0, 32))) &&
    // and the input shown is the one it binds: checked here, or this phone won't allow it (round 12 reader L1)
    (!d.target.includes('input sha256:') || (item.input != null && d.target.includes('input sha256:' + sha256hex((item.salt || '') + '\n' + sha256hex(item.input)).slice(0, 32))));
  // the target shown is the decision's own, and must be the item's (round 6 L6)
  if (item.target != null && d.target !== item.target) return false;
  if (item.kind === 'decline') return d.item === 'proposal:' + item.id && d.action === 'decline';
  return item.kind === 'proposal' && d.item === 'proposal:' + item.id && d.action === 'approve';
}
async function approve(item) {
  const h = decisionHash(item.decision);
  if (!expected(item)) return render('That isn\'t the kind of decision this button signs, so it won\'t approve.');
  if ((item.kind === 'alert' || item.kind === 'keep') && !pauseShown(item).ok) return render('The pause shown isn\'t the one this lift names, so it won\'t approve.');
  if (item.kind !== 'alert' && item.kind !== 'keep' && item.kind !== 'ask' && (item.text == null || 'sha256:' + sha256hex(item.text) !== item.decision.after_sha256)) return render('The text shown doesn\'t match what\'s being signed, so it won\'t approve.');
  if (h !== item.decision_hash) return render('This phone worked out a different hash from what it shows, so it won\'t approve.');
  if (!P.approver) return render(notApprover());   // said on every screen, removed or not yet added (round 15 L1)
  let approval;
  try { approval = await approveWithPasskey(unhex(h), location.hostname, [P.credId]); }
  catch (e) { return render(e.name === 'NotAllowedError' ? 'Cancelled. Nothing was approved.' : e.message); }
  const ok = await drop(P.daemonMailbox, { type: 'decision.approve', hash: h, approval });
  if (!ok) return render("Can't reach your computer. Nothing was approved yet.");
  screen = 'sent'; sentAt = Date.now(); render(); setTimeout(() => { if (screen === 'sent') render(); }, 21000); waitingResult = setTimeout(() => { if (screen === 'sent') render(); }, 20000);
}
async function decline(item, reason) {
  // a decline is signed too: ask the computer for the decline's decision, then approve it here
  const ok = await drop(P.daemonMailbox, { type: 'decision.decline_view', id: item.id, reason, line: '' });
  if (!ok) return render("Can't reach your computer. Nothing was declined yet.");
  screen = 'sent'; sentAt = Date.now(); render(); setTimeout(() => { if (screen === 'sent') render(); }, 21000);
}
async function sayNo(item) {
  const ok = await drop(P.daemonMailbox, { type: 'ask.decline', id: item.id });
  if (!ok) return render("Can't reach your computer. The agent keeps waiting, and hears no after ten minutes.");
  screen = 'sent'; sentAt = Date.now(); render(); setTimeout(() => { if (screen === 'sent') render(); }, 21000);
}
// the one line shown first: the agent's own words are marked as such, and the exact change is under it (D21)
function summaryLine(it) {
  if (!it.summary) return null;
  return el('p', { class: 'rec', text: (it.summary.by === 'agent' ? 'In the agent\'s words: ' : '') + it.summary.text });
}
async function pauseNow() {
  const ok = await drop(P.daemonMailbox, { type: 'latch.pause' });
  if (!ok) return render("Can't reach your computer. It isn't paused yet.");
  screen = 'sent'; sentAt = Date.now(); render(); setTimeout(() => { if (screen === 'sent') render(); }, 21000);
}

// ----------------------------------------------------------------- screens
function render(err) {
  const conn = $('conn');
  conn.textContent = P && P.paired ? '● paired' : P ? 'pairing' : 'not paired'; conn.className = 'mono conn' + (P && P.paired ? ' ok' : '');
  const s = $('screen'); const E = err ? el('p', { class: 'err', text: err }) : null;
  const frag = new URLSearchParams(location.hash.slice(1));
  if (!P && frag.get('m')) {
    const name = frag.get('n') || 'your agent';
    return s.replaceChildren(el('div', { class: 'head' }, el('img', { src: '/img/hill.webp', alt: '' }), el('div', { class: 'shade' }),
      el('div', { class: 'txt' }, el('span', { class: 'k', text: 'PAIR THIS PHONE' }), el('span', { class: 'big' }, `Approve for ${name}. `, el('span', { text: 'No account.' })))),
      el('div', { class: 'pad' }, el('p', { class: 'rec', text: 'This phone makes its own keys and a passkey. Your computer and this phone swap keys through a small relay that can\'t open what it carries. On an iPhone, add this page to your home screen first and pair from there: alerts reach only the home-screen page.' }),
        E, el('button', { type: 'button', class: 'btn go', onclick: async (ev) => { ev.target.disabled = true; try { await pair(frag); } catch (e) { P = null; save(); render(e.name === 'NotAllowedError' ? 'Cancelled. Nothing was paired.' : e.message); } } }, 'Pair with Face ID')));
  }
  if (!P) return s.replaceChildren(el('div', { class: 'pad' }, el('span', { class: 'title', text: screen === 'failed' ? 'Pairing stopped.' : 'Not paired yet.' }),
    el('p', { class: 'rec', text: screen === 'unpaired' ? 'Your computer unpaired this phone. Pair again from your computer to use it.' : screen === 'failed' ? 'The codes didn\'t match on both screens, so nothing was paired. Start again from your computer.' : 'Open Your phone on your daemon\'s local page and point this phone\'s camera at the code.' })));
  if (!P.paired && !P.code) return s.replaceChildren(el('div', { class: 'pad' }, el('span', { class: 'k', text: 'PAIRING' }), el('p', { class: 'rec', text: 'Waiting for your computer to answer.' }), E));
  if (!P.paired) return s.replaceChildren(el('div', { class: 'pad' }, el('span', { class: 'k', text: 'CHECK THE CODE' }), el('div', { class: 'code', text: P.code.slice(0, 3) + ' ' + P.code.slice(3) }),
    el('p', { class: 'rec', text: 'Your computer shows six digits too. If they\'re the same, press "They match" there.' }), E));
  const back = () => el('button', { type: 'button', class: 'back', onclick: () => { screen = 'home'; render(); } }, '← Back');
  if (screen === 'proposal' && cur) {
    return s.replaceChildren(el('div', { class: 'pad' }, back(), el('span', { class: 'k', style: 'color:var(--bronze-l)', text: `PROPOSAL ${cur.id}` }),
      el('span', { class: 'title', text: 'A change to ' + ((cur.decision || {}).target || cur.target) }), summaryLine(cur), /^tools-/.test(cur.id) ? el('p', { class: 'rec', text: 'If you decline the tools in it, they aren\'t proposed to you again for a week.' }) : null, cur.too_long ? el('p', { class: 'rec', text: 'This one is too long for the phone. Read it, and accept or decline it, on your computer.' }) : el('pre', { class: 'change', text: cur.text }),
      el('span', { class: 'hash', text: `You sign: ${cur.decision.action} ${cur.decision.item} · ${cur.decision.target} · decision ${short(decisionHash(cur.decision))}` + (decisionHash(cur.decision) === cur.decision_hash ? '' : ' · this phone won\'t sign it: the hash it was sent is different') }), P.approver ? null : el('p', { class: 'rec', text: notApprover() }), E,
      el('div', { class: 'btns' }, cur.too_long ? null : el('button', { type: 'button', class: 'btn go', onclick: () => approve(cur) }, 'Approve with Face ID'),
        cur.too_long ? null : el('button', { type: 'button', class: 'btn ghost', onclick: () => { screen = 'decline'; render(); } }, 'Decline'))));
  }
  if (screen === 'decline' && cur) {
    let pick = 'line';
    const R = [['line', 'Crosses a line'], ['rubric', 'Fails the rubric'], ['not-reached', 'Source not reached'], ['style', 'Style'], ['other', 'Other']];
    const list = el('div', { class: 'btns' });
    const paint = () => list.replaceChildren(...R.map(([k, l]) => el('button', { type: 'button', class: 'reason' + (pick === k ? ' on' : ''), onclick: () => { pick = k; paint(); } }, l)));
    paint();
    return s.replaceChildren(el('div', { class: 'pad' }, el('button', { type: 'button', class: 'back', onclick: () => { screen = 'proposal'; render(); } }, '← Back'),
      el('span', { class: 'title', text: `Why not? ${P.agent} reads this.` }), list, E, el('button', { type: 'button', class: 'btn ghost', onclick: () => decline(cur, pick) }, 'Decline')));
  }
  if (screen === 'decline-sign' && cur && cur.declineView) {
    const v = cur.declineView;
    return s.replaceChildren(el('div', { class: 'pad' }, back(), el('span', { class: 'title', text: `Decline proposal ${cur.id}: ${v.decision.reason}` }),
      el('pre', { class: 'change', text: v.content }), el('span', { class: 'hash', text: 'You sign decision ' + short(decisionHash(v.decision)) }), E,
      el('div', { class: 'btns' }, el('button', { type: 'button', class: 'btn go', onclick: () => approve({ kind: 'decline', id: cur.id, decision: v.decision, decision_hash: v.decision_hash, text: v.content }) }, 'Sign the decline with Face ID'))));
  }
  if (screen === 'ask' && cur) {
    return s.replaceChildren(el('div', { class: 'pad' }, back(), el('span', { class: 'k', style: 'color:var(--bronze-l)', text: 'ASKS EVERY TIME' }),
      el('span', { class: 'title', text: cur.target.split(' to ')[0] }),
      (cur.dests || []).length ? el('p', { class: 'rec', text: 'To: ' + cur.dests.join(', ') }) : null,
      cur.preview ? el('span', { class: 'k', text: 'THE CALL, AS IT WILL RUN' }) : null,
      cur.input != null ? el('pre', { class: 'change', text: shownInput(cur.input) }) : cur.preview ? el('pre', { class: 'change', text: cur.preview }) : el('p', { class: 'rec', text: 'Its input wasn\'t sent, so you can\'t see what it does.' }),
      cur.input == null && (cur.target || '').includes('input sha256:') ? el('p', { class: 'rec', text: 'Its input is too long for this phone to check against what you sign: allow it on your computer, or say no.' }) : null,
      el('p', { class: 'rec', text: `You marked this "ask every time". ${P.agent} is waiting for it; with no answer in ten minutes it hears no.` }),
      el('span', { class: 'hash', text: `You sign: ${cur.decision.action} ${cur.decision.item} · ${cur.decision.target} · decision ${short(decisionHash(cur.decision))}` + (decisionHash(cur.decision) === cur.decision_hash ? '' : ' · this phone won\'t sign it: the hash it was sent is different') }), E,
      el('div', { class: 'btns' }, el('button', { type: 'button', class: 'btn go', onclick: () => approve(cur) }, 'Allow once with Face ID'),
        el('button', { type: 'button', class: 'btn ghost', onclick: () => sayNo(cur) }, 'No'))));
  }
  if (screen === 'alert' && cur) {
    const ps = pauseShown(cur);                       // shown from the pause row the lift names (round 3 L6)
    return s.replaceChildren(el('div', { class: 'pad' }, back(), el('span', { class: 'k', style: 'color:var(--stop-l)', text: 'PAUSED · ' + timeOf(ps.ok ? ps.since : cur.since) + ' UTC' }),
      el('span', { class: 'title', text: ps.ok ? ps.reason.replace(/\.?$/, '.') : 'The pause shown isn\'t the one this lift names.' }), el('p', { class: 'rec', text: (ps.ok && /^paused by hand/.test(ps.reason) ? 'Paused by hand.' : 'The daemon paused the agent.') + ' Nothing else was touched. Lifting the pause needs your approval; leaving it costs nothing. To change a limit itself, use the Limits page on your computer.' }),
      ps.ok && ps.waives ? el('p', { class: 'rec', text: `Lifting it lets ${P.agent} go past the ${ps.waives.limit} limit for the rest of this ${ps.waives.period}. The limit applies again after that.` }) : null,
      ps.ok && ps.ended ? el('p', { class: 'rec', text: `The run this pause belongs to has ended, so lifting it waives nothing: ${P.agent} goes on, and the limit stays as signed.` }) : null,
      ps.ok && !ps.waives && !ps.ended && /^paused: the /.test(ps.reason) ? el('p', { class: 'rec', text: `Lifting it lets ${P.agent} go on, but this limit isn't lifted: the same thing pauses it again. Change the limit on your computer.` }) : null,
      el('span', { class: 'hash', text: `You sign: ${cur.decision.action} ${cur.decision.item} of the ${cur.decision.target} · decision ${short(decisionHash(cur.decision))}` }), E,
      el('div', { class: 'btns' }, el('button', { type: 'button', class: 'btn go', onclick: () => approve(cur) }, 'Lift the pause with Face ID'),
        cur.keep ? el('button', { type: 'button', class: 'btn ghost', onclick: () => approve({ ...cur, kind: 'keep', decision: cur.keep.decision, decision_hash: cur.keep.decision_hash }) }, 'Keep it paused, signed') : null,
        el('button', { type: 'button', class: 'btn ghost', onclick: () => { screen = 'home'; render(); } }, 'Leave it for now'))));
  }
  if (screen === 'sent') {
    return s.replaceChildren(el('div', { class: 'pad done' }, el('span', { class: 'big', text: 'Sent.' }),
      el('p', { text: sentAt && Date.now() - sentAt > 20000 ? 'Your computer hasn\'t confirmed yet. It may be asleep or offline. This phone won\'t say it\'s done until it has.' : 'Waiting for your computer to confirm…' }),
      el('button', { type: 'button', class: 'btn ghost', onclick: () => { screen = 'home'; render(); } }, 'Back')));
  }
  if (screen === 'done' && cur && cur.result) {
    const r = cur.result;
    const words = !r.ok ? (r.code === 'overtaken' || r.code === 'expired' ? ['Look again.', r.why] : ['Not done.', r.why]) : [r.title + '.', r.title === 'Paused' ? 'No approval needed for that. Only an approval lifts it.' : /^Accepted proposal/.test(r.title) ? 'Your approval is on the record. Putting the change in takes one more signature, on your computer: it\'s listed there under Needs you.' : /^Declined/.test(r.title) ? 'Your decline is on the record, signed.' : 'Your approval is on the record.'];
    return s.replaceChildren(el('div', { class: 'pad done' },
      r.ok ? el('span', { html: true }, svgCheck()) : null, el('span', { class: 'big', text: words[0] }), el('p', { text: words[1] }),
      r.ok ? el('span', { class: 'hash', text: `Recorded on your computer ${timeOf(r.recorded)} UTC${r.row ? ' · row ' + r.row : ''}` }) : null,
      el('button', { type: 'button', class: 'btn ghost', onclick: () => { screen = 'home'; cur = null; render(); } }, 'Done')));
  }
  // home
  const st = status || {}; const paused = st.paused;
  s.replaceChildren(el('div', { class: 'head' }, el('img', { src: '/img/hill.webp', alt: '' }), el('div', { class: 'shade' }),
      el('div', { class: 'txt' }, el('span', { class: 'k', text: P.agent.toUpperCase() }),
        el('span', { class: 'big' }, st.unsound || st.disc_full ? 'Stopped. ' : paused ? 'Paused. ' : 'Running. ', el('span', { text: st.spend != null ? `US$${st.spend.toFixed(2)} of US$${st.cap.toFixed(2)} this UTC day${(st.unsigned || []).includes('day_cents') ? ' (a default limit, not signed yet)' : ''}.` : '' })))),
    el('div', { class: 'pad' }, ...((digest && digest.standby || []).length ? [el('span', { class: 'k', text: 'WHAT THE STANDBY DID' }), ...standbyNotes()] : []),
      el('span', { class: 'k', text: 'NEEDS YOU' }),
      el('div', { class: 'needs' }, ...(items.length ? items.map((it) => el('button', { type: 'button', class: 'need' + (it.kind === 'alert' ? ' alert' : ''), onclick: () => { cur = it; screen = it.kind === 'alert' ? 'alert' : it.kind === 'ask' ? 'ask' : 'proposal'; render(); } },
        el('span', { class: 'tag', text: it.kind === 'alert' ? 'PAUSED · ' + timeOf(it.since) + ' UTC' : it.kind === 'ask' ? 'ASKS · ' + it.target.split(' to ')[0] + ((it.dests || []).length ? ' to ' + it.dests.join(', ') : '') : 'PROPOSAL ' + it.id }),
        el('span', { text: it.kind === 'alert' ? it.title : it.kind === 'ask' ? 'Allow this call once?' : it.summary ? (it.summary.by === 'agent' ? '“' + it.summary.text + '”' : it.summary.text) : 'A change to ' + it.target }))) : [el('p', { class: 'empty', text: 'Nothing right now.' })])),
      more ? el('p', { class: 'rec', text: `${more} more ${more === 1 ? 'waits' : 'wait'} on your computer: too many to bring here at once.` }) : null,
      digest && (digest.skipped || []).length ? el('p', { class: 'rec', text: 'Skipped while paused, not run later: ' + digest.skipped.map((x) => `${x.job} at ${timeOf(x.time)} UTC`).join(', ') + '.' }) : null,
      st.asks ? el('p', { class: 'foot', text: `${st.asks.week} asked of you this week, ${st.asks.pauses} of them pauses; ${st.asks.pushes_week} pushes.` + (st.asks.limits_wrong ? ' More than 3 pauses a week on average: the limits are wrong for this agent. Your computer shows what its runs suggest.' : '') }) : null,
      st.disc_full ? el('p', { class: 'err', text: 'The agent\'s disc is nearly full, so every call it makes is refused. On your computer, export the disc and start the agent on a new one.' }) : null,
      st.unsound ? el('p', { class: 'err', text: 'The record on your computer was changed by something other than the daemon, so every call is refused. Look at it on your computer.' }) : null,
      P.approver ? null : el('p', { class: 'rec', text: P.approverState === 'removed' ? 'Paired, but this phone\'s key isn\'t an approver now. Unpair it and pair again from your computer to approve from it.' : 'Paired. This phone can approve once your owner key adds it.' }),
      P.pushOn ? el('p', { class: st.pushes_failed_week ? 'err' : 'foot', text: st.pushes_failed_week ? `Alerts are on, but ${st.pushes_failed_week} sent to this phone this week didn't land.` : 'Alerts are on: your computer holds this phone\'s push address.' }) : null,
      ...(pushOff() ? [el('p', { class: 'err', text: pushOff().why }), pushOff().can ? el('button', { type: 'button', class: 'btn ghost', onclick: async () => { const ok = await subscribePush(true); render(ok ? undefined : Notification.permission === 'denied' ? 'Notifications are blocked for this page: allow them in the browser\'s settings first.' : 'That didn\'t take. Try again in a moment.'); } }, 'Turn on alerts') : null] : []),
      !paused ? el('button', { type: 'button', class: 'btn stop', onclick: pauseNow }, `Pause ${P.agent} now`) : null, E,
      el('p', { class: 'foot', text: 'Everything here came sealed from your own computer. The relay that carried it can\'t read it.' })));
}
// an asked call's input, laid out, with characters that reorder or hide text shown escaped (round 11 red L4)
// The input laid out as sent: indented by its own characters, never parsed into numbers and printed again, so a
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
function shownInput(t) {
  return layOut(t).replace(/[\p{Cf}\u180E]/gu, (c) => '\\u' + c.codePointAt(0).toString(16).padStart(4, '0'));
}
// why this phone can't sign: its key was removed, or the owner key hasn't added it yet (round 15 stranger L1)
function notApprover() {
  return P.approverState === 'removed' ? 'This phone\'s key isn\'t an approver now: the owner key removed it. Unpair it and pair again from your computer to approve from it.'
    : 'This phone can\'t approve yet: your owner key has to add it first.';
}
// what a standby approver did since the last digest, first, with an undo where one is possible (D22)
function standbyNotes() {
  const sb = (digest && digest.standby) || [];
  return sb.map((x) => el('div', { class: 'need' }, el('span', { class: 'tag', text: 'STANDBY · ' + timeOf(x.time) + ' UTC' }),
    el('span', { text: `The standby ${x.what} (${x.why}): ${(x.pause || 'the pause').replace(/[.]?$/, '.')}${x.after ? ' ' + x.after : ''}${x.lifted_since ? ' It was lifted since.' : ''}` }),
    x.undo === 'pause' && !(status || {}).paused ? el('button', { type: 'button', class: 'btn ghost', onclick: pauseNow }, 'Pause again') : null));
}
function svgCheck() { const d = document.createElement('span'); d.innerHTML = '<svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="#B3CDAD" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M7.5 12.5l3 3 6-6.5"/></svg>'; return d; }

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/phone/sw.js', { scope: '/phone/' }).catch(() => {});
render();
if (P && P.mailbox) { collectLoop(); if (P.paired) { drop(P.daemonMailbox, { type: 'sync.request' }); if ('Notification' in window && Notification.permission === 'granted') subscribePush(false); } }
