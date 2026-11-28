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

const { ev, mark, waitFor } = rd.makeMarks();
const S = JSON.parse(fs.readFileSync(`${REPO}/demo/.demo-state.json`, 'utf8'));
const FS = 'http://localhost:8000', ENV = S.env_key, PLAT = S.platform_key;
const ERASE = 'bhavika.parikh94@rediffmail.com';           // simulated user 101 (Faker)


const cookies = [{ name: 't', value: S.token, domain: 'localhost', path: '/' }];
const main = await rd.openChrome({ x: 0, y: 33, w: 1470, h: 859, cookies, url: `${FS}/project/1/environment/${ENV}/features` });
const tFeat = main.page;
const leaf = t => `() => [...document.querySelectorAll("body *")].filter(e => e.offsetParent && e.textContent.trim() === ${JSON.stringify(t)}).sort((a, b) => { const A = a.getBoundingClientRect(), B = b.getBoundingClientRect(); return A.width * A.height - B.width * B.height; })[0]`;
try {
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
  hid('move', 900, 500, 500); await rd.scrollToText(tFeat, 'Traits', 120); mark('s8_traits'); await sleep(10000); 
console.log('S8 OK', tFeat.url());
} catch (e) { console.error(String(e)); await tFeat.screenshot({ path: '/tmp/s8fail.png' }); }
await sleep(1500); await main.browser.close(); process.exit(0);
