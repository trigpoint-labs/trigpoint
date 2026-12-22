// SPDX-License-Identifier: Apache-2.0
// End to end: the local page and the phone page, with virtual passkeys standing in for Touch ID and Face ID,
// the owner key on "another machine" (tests/e2e_owner.py), and the disc's own checker at the end.
// Usage: node tests/e2e.js [shots folder]
const { chromium } = require('playwright'); const fs = require('fs'); const path = require('path'); const os = require('os');
const { spawn, execFileSync } = require('child_process');
const ROOT = path.join(__dirname, '..'); const OUT = process.argv[2] || '/tmp/tpd_shots'; fs.mkdirSync(OUT, { recursive: true });
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tpd-e2e-')); const STATE = path.join(DIR, 'state'); const PORT = Number(process.env.TPD_E2E_PORT) || 17781 + Math.floor(Math.random() * 1000);   // TPD_E2E_PORT on a shared machine
const DISC = process.env.TRIGPOINT_DISC || path.join(ROOT, '..', '..', 'disc', 'trigpoint');
const env = { ...process.env, TRIGPOINT_DISC: DISC, PYTHONPATH: ROOT + ':' + path.join(ROOT, 'tests') };
const py = (...a) => execFileSync('python3', [path.join(ROOT, 'tests', 'e2e_owner.py'), ...a], { env }).toString();
let fails = 0; let srvRef = null; // the agent proposes through the daemon, with its own token (D16): it never writes the place
const agentPropose = (id, text, summary) => { const f = path.join(DIR, id + '.txt'); fs.writeFileSync(f, text + '\n');
  execFileSync('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'propose', '--id', id, '--target', 'paper:MAP.md', '--file', f, '--token', path.join(STATE, 'agent.token'), '--port', String(PORT), ...(summary ? ['--summary', summary] : [])], { env }); };
const check = (c, m) => { console.log(c ? 'PASS' : 'FAIL', m); if (!c) fails++; };
const B = `http://localhost:${PORT}`;
(async () => {
  const prep = JSON.parse(py('prep', DIR));
  const srv = spawn('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'serve', '--place', prep.place, '--log-key', prep.log_key, '--state', STATE, '--port', String(PORT), '--dev'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srvRef = srv; srv.stderr.on('data', (d) => process.stderr.write('[daemon] ' + d));
  for (let i = 0; i < 60 && !fs.existsSync(STATE + '/OPEN_LINK.txt'); i++) await new Promise((r) => setTimeout(r, 200));
  await new Promise((r) => setTimeout(r, 300));
  const link = fs.readFileSync(STATE + '/OPEN_LINK.txt', 'utf8').trim(); const token = fs.readFileSync(STATE + '/cli.token', 'utf8').trim();
  const cliApi = (method, p, body) => fetch(B + '/api/' + p, { method, headers: { 'X-TP-CLI': token, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then((r) => r.json());
  const b = await chromium.launch();
  const auth = async (page) => { const c = await page.context().newCDPSession(page); await c.send('WebAuthn.enable');
    await c.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } }); return c; };
  const mac = await (await b.newContext({ viewport: { width: 1360, height: 900 } })).newPage(); await auth(mac);
  mac.on('pageerror', (e) => { console.log('[mac error]', e.message); fails++; });
  await mac.goto(B + '/'); check((await mac.textContent('h1')).length > 0 && !(await mac.isVisible('#nav button')), 'local page is locked without the per-boot link');
  await mac.goto(link); await mac.waitForSelector('.hero'); await mac.screenshot({ path: OUT + '/01_today.png', fullPage: true });
  check(await mac.isVisible('#setupBanner'), 'asks to set up signing first');
  await mac.click('#setupMac'); await mac.waitForSelector('#pendingBanner:not([hidden])'); check(true, 'passkey made; waiting for the owner key');
  // a pending passkey cannot approve
  await mac.goto(B + '/#detail/p1'); await mac.waitForSelector('pre.change');
  check(await mac.isVisible('text=and it matches'), 'the page recomputes the decision hash and the text digest from what it shows (pass line 9)');
  // pass line 9, the other half: a daemon whose answer differs from what the page shows gets no signature
  await mac.route('**/api/proposals/p1', async (route) => { const r = await route.fetch(); const j = await r.json(); j.content += 'and one more line\n'; route.fulfill({ response: r, json: j }); });
  await mac.reload(); await mac.waitForSelector('pre.change');
  check(await mac.isVisible('text=won\'t sign') && await mac.isDisabled('button.btn.go:text-is("Accept")'), 'a changed text is refused before any passkey is asked for (pass line 9)');
  await mac.unroute('**/api/proposals/p1');
  // and the other half: a decision hash that isn't the decision's gets no signature either (round 6 L5)
  await mac.route('**/api/proposals/p1', async (route) => { const r = await route.fetch(); const j = await r.json(); j.decision_hash = '0'.repeat(64); route.fulfill({ response: r, json: j }); });
  await mac.reload(); await mac.waitForSelector('pre.change');
  check(await mac.isVisible('text=won\'t sign') && await mac.isDisabled('button.btn.go:text-is("Accept")'), 'a decision hash that differs is refused before any passkey is asked for (pass line 9)');
  await mac.unroute('**/api/proposals/p1');
  // the owner adds it, on the owner's own machine
  console.log(py('add-pending', STATE, prep.owner_key).trim());
  await mac.reload(); await mac.waitForSelector('pre.change'); await mac.screenshot({ path: OUT + '/02_proposal.png', fullPage: true });
  await mac.click('button.btn.go:text-is("Accept")'); await mac.waitForSelector('text=Accepted. It\'s on the record.', { timeout: 15000 });
  check(true, 'accepted p1 with the computer\'s passkey'); await mac.screenshot({ path: OUT + '/03_accepted.png', fullPage: true });
  // accepted: the owner writes the paper as it will be, and signs exactly that (ST-M5)
  await mac.waitForSelector('textarea.paper-edit', { timeout: 10000 });
  await mac.fill('textarea.paper-edit', (await mac.inputValue('textarea.paper-edit')) + 'Check the model retirement pages every week.\n');
  await mac.click('button:text-is("Show the change to sign")'); await mac.waitForSelector('button:text-is("Put this paper in")');
  check(await mac.isVisible('text=paper MAP.md: replaced') && await mac.isEnabled('button:text-is("Put this paper in")'), 'an accepted paper is put in as the owner wrote it, shown before it is signed');
  await mac.screenshot({ path: OUT + '/03b_carry_out.png', fullPage: true });
  await mac.click('button:text-is("Put this paper in")'); await mac.waitForSelector('text=Paper changed with your signature.', { timeout: 15000 });
  check(true, 'put the accepted paper in with a signature'); await mac.waitForTimeout(1500);   // the page settles
  await mac.goto(B + '/#detail/p2'); await mac.waitForSelector('pre.change');
  await mac.click('button:text-is("Decline instead")'); await mac.click('.reasons button:text-is("Crosses a line")'); await mac.fill('input.line', 'Every quote says how fresh it is.');
  await mac.click('button:has-text("Show the decline to sign")'); await mac.waitForSelector('button:text-is("Sign the decline")');
  await mac.screenshot({ path: OUT + '/04_decline.png', fullPage: true });
  await mac.click('button:text-is("Sign the decline")'); await mac.waitForSelector('text=Declined. It\'s on the record.', { timeout: 15000 }); check(true, 'declined p2, signed (pass line 11)');
  // limits: change the day limit with a signature; pause and lift
  await mac.goto(B + '/#limits'); await mac.waitForSelector('.latchrow');
  await mac.fill('input[aria-label="Day limit (US$)"]', '2'); await mac.click('button:text-is("Change limits")');
  await mac.waitForSelector('button:text-is("Sign these limits")'); await mac.click('button:text-is("Sign these limits")');
  await mac.waitForSelector('text=US$2.00', { timeout: 15000 }); check(true, 'changed the day limit with a signature');
  await mac.click('button:has-text("Pause now")'); await mac.waitForSelector('button:has-text("Lift the pause")'); check(true, 'paused with no signature');
  await mac.screenshot({ path: OUT + '/05_limits_paused.png', fullPage: true });
  await mac.click('button:has-text("Lift the pause")'); await mac.click('button:text-is("Sign the lift")');
  await mac.waitForSelector('button:has-text("Pause now")', { timeout: 15000 }); check(true, 'lifted the pause with a signature');
  // phone pairing
  await mac.goto(B + '/#phone'); await mac.click('button:has-text("Pair a phone")'); await mac.waitForSelector('.qr svg');
  const url = await mac.getAttribute('a:has-text("open the phone page")', 'href');
  const phone = await (await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true })).newPage(); await auth(phone);
  phone.on('pageerror', (e) => { console.log('[phone error]', e.message); fails++; });
  await phone.goto(url); await phone.waitForSelector('text=Pair with Face ID'); await phone.click('text=Pair with Face ID');
  await phone.waitForSelector('.code'); const pcode = (await phone.textContent('.code')).replace(/\s/g, '');
  await mac.waitForSelector('.code', { timeout: 15000 }); const mcode = (await mac.textContent('.code')).replace(/\s/g, '');
  check(pcode === mcode && /^\d{6}$/.test(pcode), `six-digit codes match on both screens (${pcode})`);
  await mac.click('button:has-text("They match")');
  await phone.waitForSelector('text=can approve once your owner key adds it', { timeout: 15000 }); check(true, 'paired; the phone knows it can\'t approve yet');
  agentPropose('p3', 'Add: say when a page has no date.');
  await cliApi('POST', 'latch/pause', { reason: 'Nudge' }); // any write broadcasts; the phone gets the new proposal and the alert
  await phone.waitForSelector('.need:not(.alert)', { timeout: 15000 });
  await phone.click('.need:not(.alert)'); await phone.waitForSelector('pre.change'); await phone.click('text=Approve with Face ID');
  await phone.waitForSelector('text=can\'t approve yet', { timeout: 15000 }); check(true, 'a pending phone does not approve (pass line 14)');
  console.log(py('add-pending', STATE, prep.owner_key).trim());
  await cliApi('POST', 'disc/export', {}); await phone.click('text=← Back');
  await phone.waitForFunction(() => !document.body.innerText.includes('can approve once your owner key'), null, { timeout: 15000 });
  // pass line 9 on the phone: a sync whose text isn't the text its decision names gets no signature (reader L4)
  let tampered = false;
  for (let i = 0; i < 5 && !tampered; i++) {     // a true sync may still be on its way: send the lie until it is the one shown
    await cliApi('POST', 'dev/tampered-sync', {}); await new Promise((r) => setTimeout(r, 2000));
    await phone.click('.need:not(.alert)'); await phone.waitForSelector('pre.change');
    tampered = (await phone.textContent('pre.change')).includes('and one more line');
    if (!tampered) await phone.click('text=← Back');
  }
  await phone.click('text=Approve with Face ID');
  await phone.waitForSelector('text=The text shown doesn\'t match what\'s being signed', { timeout: 10000 });
  check(tampered, 'the phone page refuses to sign a text that isn\'t the one its decision names (pass line 9, phone)');
  let hashed = false;
  for (let i = 0; i < 5 && !hashed; i++) {
    await cliApi('POST', 'dev/tampered-sync', { mode: 'hash' }); await new Promise((r) => setTimeout(r, 2000));
    await phone.click('text=← Back', { timeout: 2000 }).catch(() => {}); await phone.click('.need:not(.alert)'); await phone.waitForSelector('pre.change');
    hashed = await phone.isVisible('text=the hash it was sent is different');
    if (hashed) { await phone.click('text=Approve with Face ID'); await phone.waitForSelector('text=This phone worked out a different hash', { timeout: 10000 }); }
  }
  check(hashed, 'the phone page refuses a decision hash that differs from the decision it shows (pass line 9, phone)');
  await phone.reload(); await phone.waitForSelector('.need:not(.alert)', { timeout: 15000 });     // a true sync, asked for on load
  // pass line 10 and D9 on the page: overtaken while the phone looked at it, the Done screen says "Look again"
  await phone.click('.need:not(.alert)'); await phone.waitForSelector('pre.change');
  agentPropose('p4', 'Add: one more.');
  await phone.click('text=Approve with Face ID'); await phone.waitForSelector('text=Look again.', { timeout: 20000 });
  check(true, 'an approval overtaken on its way says "Look again" on the phone, never done (D9)');
  // the one line first, marked as the agent's own words (D21)
  agentPropose('p5', 'Add: a long and careful change.', 'Adds a rule about dates');
  await mac.goto(B + '/'); await mac.waitForSelector('text=Adds a rule about dates', { timeout: 15000 });
  check(await mac.isVisible("text=(the agent's words)"), 'a proposal shows its one-line summary first, marked as the agent\'s words (D21)');
  await phone.click('text=Done'); await new Promise((r) => setTimeout(r, 6000));      // the daemon sees the new proposal
  await phone.reload(); await phone.waitForSelector('.need:not(.alert)', { timeout: 15000 });
  await phone.click('.need:not(.alert)'); await phone.waitForSelector('pre.change'); await phone.screenshot({ path: OUT + '/p4_proposal.png', fullPage: true });
  await phone.click('text=Approve with Face ID'); await phone.waitForSelector('text=Accepted proposal p3.', { timeout: 20000 }); check(true, 'accepted p3 on the phone, checked by the daemon');
  await phone.screenshot({ path: OUT + '/p5_done.png' });
  await phone.click('text=Done'); await phone.waitForSelector('.need.alert', { timeout: 15000 }); await phone.click('.need.alert');
  await phone.click('text=Lift the pause with Face ID'); await phone.waitForSelector('text=Pause lifted.', { timeout: 20000 }); check(true, 'lifted a pause from the phone');
  // relay down: the phone says so and never shows a stale done
  await phone.click('text=Done'); await phone.waitForSelector('button.btn.stop', { timeout: 15000 });   // the sync after the lift first
  await cliApi('POST', 'dev/relay', { down: true });
  await phone.click('button.btn.stop'); await phone.waitForSelector('text=Can\'t reach your computer', { timeout: 10000 }); check(true, 'relay down: the phone says it can\'t reach the computer (pass line 10)');
  await phone.screenshot({ path: OUT + '/p7_offline.png' });
  await cliApi('POST', 'dev/relay', { down: false });
  // the record, by the disc's own checker
  await mac.goto(B + '/#record'); await mac.click('button:has-text("Check the record")'); await mac.waitForSelector('.verdict');
  const verdict = await mac.textContent('.verdict'); check(!verdict.includes('fails') && verdict.includes('Every row, checkpoint and approval checks out'), 'record check: ' + verdict.slice(0, 80));
  await mac.screenshot({ path: OUT + '/08_record.png', fullPage: true });
  await b.close(); srv.kill();
  const exp = path.join(DIR, 'final.disc'); execFileSync('python3', [path.join(DISC, 'bin', 'trigpoint-disc'), 'export', prep.place, exp]);
  let v = '', code = 0; try { v = execFileSync('python3', [path.join(DISC, 'bin', 'trigpoint-verify'), '--quiet', exp, '--owner', path.join(prep.keys, 'owner.vkey')]).toString(); } catch (e) { v = String(e.stdout || ''); code = e.status || 1; }
  // --quiet: the result line alone, whatever the default output says (the verdict first, from the disc's next
  // version); the exit code, and a line that starts with the word (never a match inside "inconsistent") (ST-L12)
  const result = (v.split('\n').find((l) => l.startsWith('result: ')) || '').slice(8);
  check(code === 0 && /^consistent(-unwitnessed)?$/.test(result), 'the exported disc verifies with trigpoint-verify alone (pass line 3): exit ' + code + ', result ' + result);
  const lifts = execFileSync('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'check-lifts', prep.place], { env }).toString();
  check(lifts.trim().split('\n').every((l) => l.endsWith('checks out')), 'every lift checks out: ' + lifts.trim().replace(/\n/g, '; '));
  console.log(fails ? `${fails} FAILED` : 'ALL PASSED'); process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e.message.split('\n').slice(0, 3).join('\n')); try { srvRef && srvRef.kill(); } catch (_) {} process.exit(2); });
