// SPDX-License-Identifier: Apache-2.0
// Shared by the local page and the phone page.
// A null or false child is nothing, never the word "null" (round 3 stranger L2).
for (const m of ['replaceChildren', 'append']) {
  const real = Element.prototype[m];
  Element.prototype[m] = function (...kids) { return real.apply(this, kids.filter((k) => k != null && k !== false)); };
}
import { sha256 } from '../vendor/noble.js';
export const te = new TextEncoder();
export const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

// RFC 8785 for the shapes decisions use (strings, integers, booleans, null, arrays, objects).
export function jcs(o) {
  if (o === null) return 'null';
  if (o === true || o === false) return String(o);
  if (typeof o === 'number') { if (!Number.isInteger(o)) throw new Error('floats are not used in decisions'); return String(o); }
  if (typeof o === 'string') return JSON.stringify(o);
  if (Array.isArray(o)) return '[' + o.map(jcs).join(',') + ']';
  const keys = Object.keys(o).sort((a, b) => { // UTF-16 code unit order
    for (let i = 0; i < Math.min(a.length, b.length); i++) { const d = a.charCodeAt(i) - b.charCodeAt(i); if (d) return d; }
    return a.length - b.length; });
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcs(o[k])).join(',') + '}';
}
// What you see is what you sign: the page recomputes the hash from the decision object itself.
export const decisionHash = (d) => hex(sha256(te.encode(jcs(d))));
export const sha256hex = (s) => hex(sha256(te.encode(s)));

// WebAuthn, ES256 only, user verification required.
export async function makePasskey({ challenge, rpId, rpName, userId, userName, displayName }) {
  const c = await navigator.credentials.create({ publicKey: {
    challenge, rp: { id: rpId, name: rpName }, user: { id: userId, name: userName, displayName },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 120000, attestation: 'none',
    authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' } } });
  return { id: b64u(c.rawId), attestationObject: b64u(c.response.attestationObject), clientDataJSON: b64u(c.response.clientDataJSON) };
}
export async function approveWithPasskey(challengeBytes, rpId, credIds) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: challengeBytes, rpId, timeout: 120000, userVerification: 'required',
    allowCredentials: (credIds || []).map((id) => ({ type: 'public-key', id: unb64u(id) })) } });
  return { cred: b64u(a.rawId), authenticatorData: b64u(a.response.authenticatorData), clientDataJSON: b64u(a.response.clientDataJSON), signature: b64u(a.response.signature) };
}
export const short = (h) => h ? h.slice(0, 4) + ' ' + h.slice(4, 8) + ' ' + h.slice(8, 12) : '';
export function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(k));
  return e;
}
export const timeOf = (iso) => iso ? iso.slice(11, 16) : '';

// The pause a lift lifts, as the page shows it: read from the pause row itself, whose digest the lift object names, so
// the reason and what lifting waives are bound to what is signed. ok is false when the row isn't the one named.
const LIMIT_WORDS = { day_cents: 'day spend', month_cents: 'month spend', day_calls: "day's calls", run_cents: 'run spend', run_calls: "run's calls", run_s: 'run time', calls_per_min: 'tool calls a minute', sends_per_run: 'sends a run', sends_per_run_outside: 'sends a run after outside content', repeats_per_run: 'repeats of one call', new_dests_per_run: 'new destinations a run', asks_per_run: 'asks a run' };
const TOOL_LIMITS = ['calls_per_min', 'sends_per_run', 'sends_per_run_outside', 'repeats_per_run', 'new_dests_per_run', 'asks_per_run'];
export function pauseShown(v) {
  try {
    if (typeof v.pause_line !== 'string' || 'sha256:' + sha256hex(v.pause_line) !== v.decision.pause_row) return { ok: false };
    const r = JSON.parse(v.pause_line); const d = r.data || {};
    if (r.type !== 'pause' || typeof d.reason !== 'string') return { ok: false };
    // a tool limit's day period counts calls made with no run open only: a run's calls are counted by the run
    // (round 12 stranger M1); a run that has ended has nothing left to waive (the daemon says so: run_ended)
    const per = ['day', 'month'].includes(String(d.period).split(':')[0]) ? String(d.period).split(':')[0] : 'run';
    const toolLimit = TOOL_LIMITS.includes(d.limit);
    return { ok: true, reason: d.reason, since: r.time, waives: d.limit && d.period && !v.run_ended ? { limit: LIMIT_WORDS[d.limit] || d.limit, period: per === 'day' ? 'UTC day (it ends at ' + utcDayEnds() + ' your time)' + (toolLimit ? ', for tool calls made with no run open' : '') : per === 'month' ? 'UTC month' : per } : null, ended: !!v.run_ended };
  } catch (_) { return { ok: false }; }
}

// when the day the limits count (a UTC day) ends, in this device's own time (round 18 stranger L1)
export function utcDayEnds() {
  const n = new Date(); const end = new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate() + 1));
  return end.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
