// Demo take for Trait Firewall, built on the hackathon-demo-video skill (realdesk.mjs: real Chrome, real Terminal,
// real OS mouse and keyboard, Cap recording with watchdog).
//   ./demo/reset.sh && node video/take.mjs video/takes/t1 [--nocap]
import fs from 'node:fs';
import os from 'node:os';
import { execSync, spawn } from 'node:child_process';
const SKILL = process.env.DEMO_SKILL || `${os.homedir()}/.claude/skills/hackathon-demo-video`;
const rd = await import(`${SKILL}/scripts/realdesk.mjs`);
const { sleep, hid, abort } = rd;
const REPO = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const [out, ...flags] = process.argv.slice(2); const NOCAP = flags.includes('--nocap'); fs.mkdirSync(out, { recursive: true });
const { ev, mark, waitFor } = rd.makeMarks();
const S = JSON.parse(fs.readFileSync(`${REPO}/demo/.demo-state.json`, 'utf8'));
const FS = 'http://localhost:8000', ENV = S.env_key, PLAT = S.platform_key;
const ERASE = 'bhavika.parikh94@rediffmail.com';           // simulated user 101 (Faker)

// ---- 0. hygiene
rd.killStale({ ports: [8765] }); rd.assertCleanKeys();
try { execSync('pkill -f "seed.py traffic"'); } catch {}

// placeholder pages the reports will replace, served from out/
fs.mkdirSync(`${REPO}/out`, { recursive: true });
const ph = t => `<!doctype html><meta charset=utf-8><body style="font:15px -apple-system,sans-serif;color:#8b919c;display:grid;place-items:center;height:90vh;background:#f7f7f5">${t}</body>`;
fs.writeFileSync(`${REPO}/out/scan-before.html`, ph('The scan report appears here after <code>tfw scan</code>.'));
fs.writeFileSync(`${REPO}/out/receipt.html`, ph('The erasure receipt appears here after <code>tfw erase</code>.'));
const srv = spawn('python3', ['-m', 'http.server', '8765', '--bind', '127.0.0.1', '--directory', `${REPO}/out`], { stdio: 'ignore', detached: true });
await sleep(800);

// ---- 1-2. windows: Chrome tabs in Cmd+1..6 order, then Terminal
const cookies = [{ name: 't', value: S.token, domain: 'localhost', path: '/' }];
const IDENT = JSON.parse(execSync(`curl -s -H "Authorization: Token ${S.token}" "${FS}/api/v1/environments/${ENV}/identities/?q=osha.swaminathan31"`).toString()).results[0];
const main = await rd.openChrome({ x: 0, y: 33, w: 1470, h: 859, cookies, url: `${FS}/project/1/environment/${ENV}/users/${IDENT.identifier}/${IDENT.id}` });
const tFeat = await rd.addTab(main.browser, `${FS}/project/1/environment/${ENV}/features`, cookies);
const tPlat = await rd.addTab(main.browser, `${FS}/project/2/environment/${PLAT}/features`, cookies);
const tLive = await rd.addTab(main.browser, 'http://localhost:8080/_tfw');
const tScan = await rd.addTab(main.browser, 'http://127.0.0.1:8765/scan-before.html');
const tRcpt = await rd.addTab(main.browser, 'http://127.0.0.1:8765/receipt.html');
const page = main.page;
// close Flagsmith's first-run banners, if any, before recording
for (const p of [page, tFeat, tPlat]) { try { await p.evaluate(() => document.querySelectorAll('[class*=announcement] button, .banner button[aria-label=close]').forEach(b => b.click())); } catch {} }
await page.bringToFront();
const term = rd.openTerminal({ cwd: `${REPO} && source demo/env.sh` });
fs.writeFileSync('/tmp/rt_mainpid', String(main.pid));

const leaf = t => `() => [...document.querySelectorAll("body *")].filter(e => e.offsetParent && e.textContent.trim() === ${JSON.stringify(t)}).sort((a, b) => { const A = a.getBoundingClientRect(), B = b.getBoundingClientRect(); return A.width * A.height - B.width * B.height; })[0]`;
const busy = () => { try { execSync('pgrep -f "trait-firewall/.venv/bin/tfw"'); return true; } catch { return false; } };
async function run(cmd, { hold = 9000, max = 180000 } = {}) {      // type a command in OUR terminal, wait until tfw exits, hold the result
  await rd.termType(term, cmd, 16); await sleep(1500); const s = Date.now();
  while (busy()) { if (Date.now() - s > max) abort('command did not finish: ' + cmd); await sleep(400); }
  await sleep(hold);
}
async function showChrome(n, p) { await rd.raise(main.pid, 'chrome'); await rd.showTab(main.pid, n, p); await sleep(900); }
const stats = async () => JSON.parse(execSync('curl -s localhost:8080/_tfw/api/stats').toString());

// ---- 4. record
const cap = new rd.CapRecorder(out);
try {
  await rd.raise(main.pid, 'main window'); hid('move', 735, 480, 300);
  if (!NOCAP) { cap.start(); cap.watchdog(n => mark('cap_restart_' + n)); }
  mark('cap_start'); await sleep(3000);

  // S1: the problem, in Flagsmith's own dashboard
  mark('s1_identity');
  await sleep(4000);
  hid('move', 900, 500, 600); await rd.scrollToText(page, 'Traits', 120); mark('s1_traits');
  await rd.moveTo(page, leaf('phone'), 900); await sleep(9000); mark('s1_end');

  // S2: scan (database, read-only) + baseline
  termFrontAndMark('s2_scan');
  await run('clear; tfw scan --html out/scan-before.html --health', { hold: 11000 }); mark('s2_scan_done');
  await showChrome(5, tScan); hid('key', 'cmd+r'); await sleep(2500); mark('s2_report');
  hid('move', 735, 560, 700); await sleep(11000);
  await rd.scrollToText(tScan, 'Findings', 160); await sleep(8000); mark('s2_end');

  // S3: the same findings inside Flagsmith (Feature Health)
  await showChrome(2, tFeat); hid('key', 'cmd+r'); await sleep(3500); mark('s3_features');
  await rd.moveTo(tFeat, leaf('Unhealthy'), 900); await sleep(6000);
  await rd.clickOn(tFeat, leaf('elder_mode'), 900); await sleep(2200);
  await rd.clickOn(tFeat, leaf('Health'), 800); await sleep(1800); mark('s3_health');
  await rd.moveTo(tFeat, leaf('Trait Firewall'), 900); await sleep(10000);
  hid('key', 'escape'); await sleep(800); mark('s3_end');

  // S4: baseline, then the app starts sending traffic through the firewall (monitor mode)
  termFrontAndMark('s4_baseline');
  await run('clear; tfw verify --users demo/users.jsonl --save-baseline out/baseline.json', { hold: 4000 });
  await rd.termType(term, './demo/simulate-app.sh 1.2 &', 16); await sleep(2500); mark('s4_app');
  await showChrome(4, tLive); mark('s4_live_monitor');
  for (let i = 0; i < 40 && (await stats()).would < 6; i++) await sleep(500);
  await rd.moveTo(tLive, '() => document.querySelector("#mode")', 900); await sleep(9000); mark('s4_end');

  // S5: flip firewall_enforce in Flagsmith (the Platform project)
  await showChrome(3, tPlat); hid('key', 'cmd+r'); await sleep(3000); mark('s5_platform');
  await rd.moveTo(tPlat, leaf('firewall_policy'), 900); await sleep(3500);
  await rd.clickOn(tPlat, '() => [...document.querySelectorAll(\'[data-test="feature-switch-1-off"]\')].find(e => e.offsetParent)', 900); mark('s5_toggle');
  await sleep(1500);
  await rd.clickOn(tPlat, '() => document.querySelector("#confirm-toggle-feature-btn")', 800); mark('s5_confirm');
  await sleep(2500);
  await showChrome(4, tLive);
  for (let i = 0; i < 40 && (await stats()).mode !== 'enforce'; i++) await sleep(500);
  mark('s5_enforce_seen');
  await rd.moveTo(tLive, '() => document.querySelector("#mode")', 700); await sleep(5000);
  await rd.moveTo(tLive, '() => document.querySelector("#feed")', 900); await sleep(9000); mark('s5_end');
  for (let i = 0; i < 120; i++) { try { execSync('pgrep -f "seed.py traffic"'); await sleep(1000); } catch { break; } }
  mark('s5_app_done');

  // S6: check, migrate, rewrite segments
  termFrontAndMark('s6_check');
  await run('clear; tfw check --fix', { hold: 10000 }); mark('s6_check_done');
  await run('clear; tfw migrate --apply && tfw check --fix --apply | grep -E "^(done|skip)"', { hold: 11000 }); mark('s6_end');

  // S7: verify against the baseline
  mark('s7_verify');
  await run('clear; tfw verify --users demo/users.jsonl --baseline out/baseline.json', { hold: 11000 }); mark('s7_end');

  // S8: scan again; Flagsmith turns green; the identity now holds only coarse traits
  mark('s8_scan');
  await run('clear; tfw scan --health', { hold: 8000 }); mark('s8_scan_done');
  await showChrome(2, tFeat); hid('key', 'cmd+r'); await sleep(4500); mark('s8_features'); await sleep(5000);
  for (let a = 0; a < 3 && !/\/(identities|users)/.test(tFeat.url()); a++) {
    await rd.clickOn(tFeat, '() => [...document.querySelectorAll("a")].find(a => a.textContent.trim() === "Identities" && a.offsetParent) || [...document.querySelectorAll("body *")].filter(e => e.offsetParent && e.textContent.trim() === "Identities").pop()', 900);
    for (let i = 0; i < 8 && !/\/(identities|users)/.test(tFeat.url()); i++) await sleep(500);
  }
  if (!/\/(identities|users)/.test(tFeat.url())) abort('identities page did not open: ' + tFeat.url());
  const HFIND = '() => [...document.querySelectorAll("body *")].find(e => e.offsetParent && /^h_[a-z2-7]{20}$/.test(e.textContent.trim()) && ![...e.children].some(c => /^h_/.test(c.textContent.trim())))';
  for (let i = 0; i < 30 && !(await tFeat.evaluate(f => !!new Function('return (' + f + ')')()(), HFIND)); i++) await sleep(500);
  await sleep(1500); mark('s8_identities');
  await rd.moveTo(tFeat, HFIND, 900); await sleep(4000);
  await rd.clickOn(tFeat, HFIND, 600);
  for (let i = 0; i < 30 && !(await tFeat.evaluate(() => [...document.querySelectorAll('h5')].some(h => h.textContent.trim() === 'Traits'))); i++) await sleep(500);
  await sleep(1200);
  hid('move', 900, 500, 500); await rd.scrollToText(tFeat, 'Traits', 120); mark('s8_traits'); await sleep(10000); mark('s8_end');

  // S9: erase one person, signed receipt
  termFrontAndMark('s9_erase');
  await run(`clear; tfw erase ${ERASE} --apply --html out/receipt.html`, { hold: 8000 }); mark('s9_erase_done');
  await showChrome(6, tRcpt); hid('key', 'cmd+r'); await sleep(2500); mark('s9_receipt');
  hid('move', 735, 520, 700); await sleep(10000); mark('finished');
} catch (e) { console.error(String(e)); ev.error = String(e); for (const [n, p] of [['1', page], ['2', tFeat], ['3', tPlat], ['4', tLive], ['5', tScan], ['6', tRcpt]]) { try { await p.screenshot({ path: `${out}/fail_tab${n}.png` }); } catch {} } }
cap.stop();
fs.writeFileSync(`${out}/events.json`, JSON.stringify({ ev, caps: cap.parts }, null, 1));
try { process.kill(-srv.pid); } catch {}
console.log(ev.error ? 'TAKE FAILED' : 'TAKE OK');
process.exit(0);

function termFrontAndMark(k) { rd.termFront(term); mark(k); }
