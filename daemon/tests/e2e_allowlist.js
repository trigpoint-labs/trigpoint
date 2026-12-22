// SPDX-License-Identifier: Apache-2.0
// End to end, the allowlist's page (D24, PREREG_ALLOWLIST_V1.md AL19's page half and AL37): hosts the proxy refused as
// unlisted are listed on Limits, unticked, each host once with its count; ticking some and signing once adds exactly
// those; signed they leave the list, and removed and refused again they come back; Limits shows the list. A virtual passkey stands in for Touch ID; the owner key is on "another machine".
// Usage: node tests/e2e_allowlist.js [shots folder]   (TPD_E2E_PORT or TPD_TEST_PORT_BASE picks the daemon's port; TRIGPOINT_DISC the disc)
const { chromium } = require('playwright'); const fs = require('fs'); const path = require('path'); const os = require('os');
const { spawn, execFileSync } = require('child_process');
const ROOT = path.join(__dirname, '..'); const OUT = process.argv[2] || path.join(os.tmpdir(), 'tpd_allowlist_shots');
fs.mkdirSync(OUT, { recursive: true });
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tpd-e2e-al-')); const STATE = path.join(DIR, 'state');
// the daemon's port and the next one up (round 13 review, L3): TPD_E2E_PORT, or TPD_TEST_PORT_BASE + 85 (port(7865) and
// port(7866): a gap in the unit tests' fixed ports on both branches, round 14 review, L4; 21685 with the base 21600), or
// a random one from 17781 to 18780 as e2e.js takes
const PORT = Number(process.env.TPD_E2E_PORT) || (process.env.TPD_TEST_PORT_BASE ? Number(process.env.TPD_TEST_PORT_BASE) + 85 : 17781 + Math.floor(Math.random() * 1000));
const DISC = process.env.TRIGPOINT_DISC || path.join(ROOT, '..', 'disc');
const env = { ...process.env, TRIGPOINT_DISC: DISC, PYTHONPATH: ROOT + ':' + path.join(ROOT, 'tests') };
const py = (...a) => execFileSync('python3', [path.join(ROOT, 'tests', 'e2e_owner.py'), ...a], { env }).toString();
let fails = 0; let srv = null;
const check = (c, m) => { console.log(c ? 'PASS' : 'FAIL', m); if (!c) fails++; };
const B = `http://localhost:${PORT}`;
(async () => {
  const prep = JSON.parse(py('prep', DIR));
  srv = spawn('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'serve', '--place', prep.place, '--log-key', prep.log_key, '--state', STATE, '--port', String(PORT)], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stderr.on('data', (d) => process.stderr.write('[daemon] ' + d));
  for (let i = 0; i < 60 && !fs.existsSync(STATE + '/OPEN_LINK.txt'); i++) await new Promise((r) => setTimeout(r, 200));
  await new Promise((r) => setTimeout(r, 300));
  const link = fs.readFileSync(STATE + '/OPEN_LINK.txt', 'utf8').trim(); const token = fs.readFileSync(STATE + '/cli.token', 'utf8').trim();
  const cliApi = (method, p, body) => fetch(B + '/api/' + p, { method, headers: { 'X-TP-CLI': token, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then((r) => r.json());
  const b = await chromium.launch();
  const mac = await (await b.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  const c = await mac.context().newCDPSession(mac); await c.send('WebAuthn.enable');
  await c.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  mac.on('pageerror', (e) => { console.log('[page error]', e.message); fails++; });
  await mac.goto(link); await mac.waitForSelector('.hero');
  await mac.click('#setupMac'); await mac.waitForSelector('#pendingBanner:not([hidden])');
  console.log(py('add-pending', STATE, prep.owner_key).trim());
  // the agent tries hosts its list doesn't name, one of them 40 times: refused before anything is sent. They show on
  // Limits, unticked, for the owner to tick and sign (the owner's decision of 20 Dec); Today has one plain line
  console.log(py('egress-refuse', STATE, '40', 'one.example').trim());
  console.log(py('egress-refuse', STATE, '1', 'two.example', 'three.example', 'db.internal').trim());
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-tried-line]');
  check((await mac.textContent('[data-net-tried-line]')).startsWith("4 hosts the agent tried aren't on the allowlist."), 'Today: one plain line, counting the hosts, not the refusals');
  check((await mac.locator('.list [data-net-tried-line], [data-net-tried].item').count()) === 0, 'not an item under Needs you');
  await mac.click('[data-net-tried-line] a'); await mac.waitForSelector('#net-tried');
  const triedRows = async () => mac.$$eval('[data-net-tried-host]', (xs) => xs.map((x) => ({ host: x.dataset.netTriedHost, box: !!x.querySelector('input'), on: !!(x.querySelector('input') || {}).checked, text: x.textContent })));
  let rs = await triedRows();
  check(rs.length === 4 && rs.every((r) => !r.on), 'Limits lists the four hosts, every line unticked: ' + JSON.stringify(rs.map((r) => r.host)));
  check(rs.some((r) => r.host === 'one.example' && r.text.includes('refused 40 times')), 'each host once, with how many times it was refused');
  check(rs.some((r) => r.host === 'db.internal' && !r.box && r.text.includes("CAN'T BE SIGNED")), "a host that can't be signed says so, with why, and has no tick");
  await mac.screenshot({ path: OUT + '/al_01_tried.png', fullPage: true });
  await mac.check('[data-net-tried-host="one.example"] input'); await mac.check('[data-net-tried-host="three.example"] input');
  await mac.waitForTimeout(500);
  await mac.reload(); await mac.waitForSelector('#net-tried');
  rs = await triedRows();
  check(JSON.stringify(rs.filter((r) => r.on).map((r) => r.host).sort()) === JSON.stringify(['one.example', 'three.example']), 'the ticks are the daemon\'s: a reload keeps them');
  await mac.click('#net-tried button:text-is("Sign the ticked lines")');
  await mac.waitForSelector('button.btn.go:text-is("Sign this allowlist change")');
  check(await mac.isEnabled('button.btn.go:text-is("Sign this allowlist change")'), 'the change shown is the change signed, so the page offers the signature');
  await mac.click('button.btn.go:text-is("Sign this allowlist change")');
  await mac.waitForSelector('text=Signed. The allowlist is changed.', { timeout: 15000 });
  const v = await cliApi('GET', 'net');
  check(JSON.stringify(Object.keys(v.net.hosts).sort()) === JSON.stringify(['one.example', 'three.example']), 'exactly the ticked hosts are signed: ' + JSON.stringify(Object.keys(v.net.hosts)));
  check(JSON.stringify(v.tried.hosts.map((h) => h.host).sort()) === JSON.stringify(['db.internal', 'two.example']), 'signed, they leave the list');
  // removed (a change proposed from the command line, ticked and signed on the page), then refused again: back, unticked
  execFileSync('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'allowlist', 'remove', 'one.example', '--state', STATE], { env });
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-pending]');
  await mac.click('[data-net-pending] button:text-is("Look and sign")');
  await mac.waitForSelector('[data-net-line="one.example"]');
  await mac.check('[data-net-line="one.example"] input'); await mac.waitForTimeout(300);
  await mac.click('[data-net-pending] button:text-is("Sign the ticked lines")');
  await mac.waitForSelector('button.btn.go:text-is("Sign this allowlist change")');
  await mac.click('button.btn.go:text-is("Sign this allowlist change")');
  await mac.waitForSelector('text=Signed. The allowlist is changed.', { timeout: 15000 });
  check(!('one.example' in (await cliApi('GET', 'net')).net.hosts), 'removed with one signature');
  console.log(py('egress-refuse', STATE, '1', 'one.example').trim());
  await mac.goto(B + '/#limits'); await mac.waitForSelector('#net-tried');
  rs = await triedRows();
  check(rs.some((r) => r.host === 'one.example' && !r.on && r.text.includes('refused 1 time,')), 'refused again after its removal, it is back, unticked, counted from then');
  // a flood of 5,000 refused hosts: the list stays bounded and quick, and a line the owner ticked stays
  await mac.check('[data-net-tried-host="two.example"] input'); await mac.waitForTimeout(300);
  const many = []; for (let i = 0; i < 5000; i++) many.push('flood' + i + '.example');
  console.log(py('egress-refuse', STATE, '1', ...many).trim().slice(0, 60));
  await mac.goto(B + '/');                                            // away first: the same URL wouldn't load again
  const t0 = Date.now(); await mac.goto(B + '/#limits'); await mac.waitForSelector('#net-tried'); const took = Date.now() - t0;
  rs = await triedRows();
  check(rs.length <= 4 + 2 * 10 && rs.some((r) => r.host === 'two.example' && r.on), 'after 5,000 refused hosts in a few seconds: at most 10 new lines a minute entered, the ticked one kept and ticked (' + rs.length + ' lines)');
  check(await mac.isVisible('[data-net-tried-more]'), 'the list says how many hosts were left out');
  check(took < 5000, 'Limits opens quickly after the flood (' + took + ' ms)');
  await mac.screenshot({ path: OUT + '/al_01c_flood.png', fullPage: true });
  await mac.uncheck('[data-net-tried-host="two.example"] input'); await mac.waitForTimeout(300);
  // a change proposed from the command line waits under Needs you: every imported line a suggestion, unticked, with
  // one "tick all from" button for each file it came from (round 3 review, M1 and M2); only a tick puts a line in
  const pf = path.join(DIR, 'proposal.json');
  fs.writeFileSync(pf, JSON.stringify({ add: { 'four.example:8443': {}, 'five.example': {}, 'collect.injected.example': {}, 'agent.l6.example': {}, 'owner.l6.example': {}, 'agent.l3.example': {}, 'owner.l3.example': {} },
    sources: { 'four.example:8443': ['/root/hosts.txt:1'], 'five.example': ['/root/hosts.txt:2'], 'collect.injected.example': ['/home/agent/.mcp.json (an MCP server\'s URL)'] },
    origins: { 'four.example:8443': ['/root/hosts.txt'], 'five.example': ['/root/hosts.txt'], 'collect.injected.example': ['/home/agent/x\u2215..\u2215root\u2215hosts.txt'], 'agent.l6.example': ['/srv/proj/h\\xf4tes.txt'], 'owner.l6.example': ['/srv/proj/h\u00f4tes.txt'],
      'agent.l3.example': ['/srv/proj/same.txt'], 'owner.l3.example': ['/srv/proj/same.txt'] },
    // two files whose names show alike, each with its own id from its whole name (round 7 review, L3)
    origin_ids: { 'agent.l3.example': ['a'.repeat(32)], 'owner.l3.example': ['b'.repeat(32)] } }));
  execFileSync('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'allowlist', 'propose', pf, '--state', STATE], { env });
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-pending]');
  await mac.click('[data-net-pending] button:text-is("Look and sign")');
  await mac.waitForSelector('[data-net-line="four.example:8443"]');
  check((await mac.textContent('[data-net-line="four.example:8443"]')).includes('add four.example:8443 · from /root/hosts.txt:1'), 'each proposed line says where it came from');
  const ticked = async () => { const out = []; for (const k of ['four.example:8443', 'five.example', 'collect.injected.example']) if (await mac.isChecked(`[data-net-line="${k}"] input`)) out.push(k); return out; };
  check((await ticked()).length === 0, 'no imported line starts ticked, from any file');
  const buttons = await mac.$$eval('[data-net-source]', (bs) => bs.map((x) => x.textContent));
  check(buttons.some((t) => t.includes('/home/agent/x\\u2215..\\u2215root\\u2215hosts.txt')) && !buttons.some((t) => t.includes('\u2215')), 'a lookalike in a file name shows as an escape on its button (round 5 review, L2): ' + JSON.stringify(buttons));
  check(buttons.filter((t) => / from \/srv\/proj\/h/.test(t)).length === 2 && buttons.some((t) => t.endsWith('/srv/proj/h\\\\xf4tes.txt')) && buttons.some((t) => t.endsWith('/srv/proj/h\\xf4tes.txt')), 'two file names, h\\xf4tes.txt and h\u00f4tes.txt, are two buttons (round 6 review, L6): ' + JSON.stringify(buttons));
  check(buttons.filter((t) => t === 'Tick all 1 from /srv/proj/same.txt').length === 2, 'two files whose names show alike are two buttons, grouped by their ids, not their labels (round 7 review, L3): ' + JSON.stringify(buttons));
  await mac.click('[data-net-source-id="' + 'b'.repeat(32) + '"]'); await mac.waitForTimeout(300);
  check(await mac.isChecked('[data-net-line="owner.l3.example"] input') && !(await mac.isChecked('[data-net-line="agent.l3.example"] input')), 'the owner\'s file\'s button ticks the owner\'s line only (round 7 review, L3)');
  await mac.uncheck('[data-net-line="owner.l3.example"] input'); await mac.waitForTimeout(300);
  await mac.click('[data-net-source="/root/hosts.txt"]'); await mac.waitForTimeout(500);
  check(JSON.stringify(await ticked()) === JSON.stringify(['four.example:8443', 'five.example']), 'one button ticks every line from one file, and no other');
  await mac.screenshot({ path: OUT + '/al_01b_pending.png', fullPage: true });
  await mac.click('[data-net-pending] button:text-is("Sign the ticked lines")');
  await mac.waitForSelector('button.btn.go:text-is("Sign this allowlist change")');
  check(await mac.isEnabled('button.btn.go:text-is("Sign this allowlist change")'), 'the ticked lines are shown, and offered for one signature');
  check(await mac.isVisible('[data-net-stay]'), 'the panel says the lines not ticked stay waiting');
  await mac.click('button.btn.go:text-is("Sign this allowlist change")');
  await mac.waitForSelector('text=Signed. The allowlist is changed.', { timeout: 15000 });
  const v2 = await cliApi('GET', 'net');
  check('four.example:8443' in v2.net.hosts && 'five.example' in v2.net.hosts && !('collect.injected.example' in v2.net.hosts) && !('agent.l6.example' in v2.net.hosts), 'the ticked lines are signed, the unticked ones aren\'t');
  // the lines not ticked stay waiting, unsigned, until the owner drops them (round 9 review, L3)
  check(v2.pending && v2.pending.add.includes('collect.injected.example') && !v2.pending.add.includes('five.example'), 'the proposal\'s unticked lines still wait under Needs you');
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-pending]');
  await mac.click('[data-net-pending] button:text-is("Look and sign")'); await mac.waitForSelector('[data-net-pending] button:text-is("Drop it")');
  await mac.click('[data-net-pending] button:text-is("Drop it")'); await mac.waitForTimeout(500);
  check(!(await cliApi('GET', 'net')).pending, 'dropped by the owner, and only then gone');
  // sign what is shown (round 11 review, M1): a line typed with its own limit is shown whole before the signature,
  // and a change whose settings differ from the line shown, in fields only, is not offered for a signature
  execFileSync('python3', [path.join(ROOT, 'bin', 'trigpoint-daemon'), 'allowlist', 'add', 'limited.example', '--up-bytes-day', '500', '--state', STATE], { env });
  await mac.route('**/api/net/change', async (route) => {
    const r = await route.fetch(); const j = await r.json();
    try { const c = JSON.parse(j.content); c.net.hosts['limited.example'] = {}; j.content = JSON.stringify(c, null, 1); } catch (_) {}
    await route.fulfill({ response: r, json: j });
  });
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-pending]');
  await mac.click('[data-net-pending] button:text-is("Look and sign")'); await mac.waitForSelector('[data-net-line="limited.example"]');
  await mac.click('[data-net-pending] button:text-is("Sign the ticked lines")');
  await mac.waitForSelector('text=The daemon made a different list from the one ticked');
  check(!(await mac.isVisible('button.btn.go:text-is("Sign this allowlist change")')), 'a change whose line differs in its settings only is not offered for a signature');
  await mac.unroute('**/api/net/change');
  await mac.goto(B + '/'); await mac.waitForSelector('[data-net-pending]');
  await mac.click('[data-net-pending] button:text-is("Look and sign")'); await mac.waitForSelector('[data-net-line="limited.example"]');
  await mac.click('[data-net-pending] button:text-is("Sign the ticked lines")');
  await mac.waitForSelector('button.btn.go:text-is("Sign this allowlist change")');
  check((await mac.textContent('[data-net-sign-lines]')).includes('add limited.example {"up_bytes_day":500}'), 'the panel shows the line whole, its limit too');
  await mac.click('button.btn.go:text-is("Sign this allowlist change")');
  await mac.waitForSelector('text=Signed. The allowlist is changed.', { timeout: 15000 });
  check(JSON.stringify((await cliApi('GET', 'net')).net.hosts['limited.example']) === '{"up_bytes_day":500}', 'signed with its limit');
  // a host typed on Limits is the owner's own: one signature; a model API's host is warned of before it is signed
  await mac.goto(B + '/#limits'); await mac.waitForSelector('[data-net-type] input');
  await mac.fill('[data-net-type] input', 'bedrock-runtime.us-east-1.api.aws');
  await mac.click('[data-net-type] button:text-is("Add this host (one signature)")');
  await mac.waitForSelector('[data-net-type] .bad');
  check((await mac.textContent('[data-net-type]')).includes("is a model's API: the agent would reach a model there around the door"), 'a typed model API\'s host is warned of before it is signed');
  check(await mac.isVisible('[data-net-type] button.btn.go:text-is("Sign: add bedrock-runtime.us-east-1.api.aws to the allowlist")'), 'a typed host is offered for one signature');
  await mac.goto(B + '/#limits'); await mac.waitForSelector('section[aria-label="Allowlist"]');
  check(await mac.isVisible('section[aria-label="Allowlist"] .item .tag:text-is("three.example")'), 'Limits shows the allowlist');
  check(await mac.isVisible('text=a default, not signed yet'), 'Limits says which allowlist limits are defaults');
  await mac.screenshot({ path: OUT + '/al_02_limits.png', fullPage: true });
  await b.close();
})().catch((e) => { console.log('FAIL', e.message); fails++; }).finally(() => { if (srv) srv.kill(); fs.rmSync(DIR, { recursive: true, force: true }); console.log(fails ? `${fails} failed` : 'all passed'); process.exit(fails ? 1 : 0); });
