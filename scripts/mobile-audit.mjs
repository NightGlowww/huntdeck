#!/usr/bin/env node
// Actual Chrome/CDP mobile navigation checks. No automation dependencies.
// node scripts/mobile-audit.mjs --base http://127.0.0.1:8080 --out /tmp/hd-mobile
// Protected instance: --cookie-file /private/session.cookies (huntdeck session).
// Reports contain only geometry and booleans; screenshots can contain private
// program data, so keep the output directory private and never commit it.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assertAccessSession, readSessionCookieFile } from './session-cookie.mjs';

const flag = (name, fallback) => {
  const i = process.argv.indexOf('--' + name);
  return i < 0 ? fallback : process.argv[i + 1] || fallback;
};
const base = flag('base', 'http://127.0.0.1:8080').replace(/\/$/, '');
const out = flag('out', join(tmpdir(), 'huntdeck-mobile-audit'));
const cookieFile = flag('cookie-file', '');
const chromePath = flag('chrome', existsSync('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
  ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' : 'chromium');
const widths = [320, 390, 430, 768, 1280];
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const checks = [];
const check = (name, pass, geometry = {}) => {
  checks.push({ name, pass: Boolean(pass), ...geometry });
  console.log(`${pass ? 'PASS' : 'FAIL'} ${name}`);
};
const skip = name => { checks.push({ name, skipped: true }); console.log(`SKIP ${name}`); };
await mkdir(out, { recursive: true, mode: 0o700 });
const profile = await mkdtemp(join(tmpdir(), 'huntdeck-mobile-chrome-'));
let chrome, ws, session, nextId = 0;
const pending = new Map();

try {
  const access = cookieFile ? await readSessionCookieFile(cookieFile, base) : { required: false, cookies: [] };
  // Chrome selects a free port and writes it to its private temporary profile.
  chrome = spawn(chromePath, ['--headless=new', '--remote-debugging-port=0',
    '--user-data-dir=' + profile, '--disable-gpu', '--no-first-run', 'about:blank'], { stdio: 'ignore' });
  let launchError;
  chrome.on('error', error => { launchError = error; });
  const { readFile } = await import('node:fs/promises');
  let port;
  for (let i = 0; i < 100; i++) {
    if (launchError) throw new Error('Chrome could not start');
    try { port = Number((await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]); break; }
    catch { await sleep(100); }
  }
  if (!port) throw new Error('Chrome did not expose its debugging port');
  const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  ws = new WebSocket(version.webSocketDebuggerUrl);
  ws.onmessage = event => {
    const message = JSON.parse(event.data);
    const waiter = pending.get(message.id);
    if (!waiter) return;
    pending.delete(message.id);
    clearTimeout(waiter.timer);
    if (message.error) waiter.reject(new Error('CDP command failed: ' + waiter.method));
    else waiter.resolve(message.result);
  };
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const send = (method, params = {}, sid = session) => new Promise((resolve, reject) => {
    const id = ++nextId;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('CDP timeout: ' + method)); }, 15000);
    pending.set(id, { resolve, reject, timer, method });
    ws.send(JSON.stringify({ id, method, params, ...(sid ? { sessionId: sid } : {}) }));
  });
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  ({ sessionId: session } = await send('Target.attachToTarget', { targetId, flatten: true }));
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Network.enable');
  const ev = async expression => {
    const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error('Browser probe failed');
    return result.result?.value;
  };
  const until = async expression => {
    for (let i = 0; i < 80; i++) { if (await ev(expression)) return true; await sleep(100); }
    return false;
  };
  const navigate = async path => {
    await send('Page.navigate', { url: base + path });
    if (!await until(`location.pathname === ${JSON.stringify(path.split('?')[0])} && document.readyState === 'complete'`)) {
      throw new Error('Page did not finish loading (authentication or server unavailable)');
    }
    await sleep(180);
  };
  const viewport = async (width, height = width < 700 ? 844 : 900) => {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 700 });
    await send('Emulation.setTouchEmulationEnabled', { enabled: width < 700, maxTouchPoints: 5 });
    await sleep(220);
  };
  const screenshot = async name => {
    const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    await writeFile(join(out, name + '.png'), Buffer.from(shot.data, 'base64'), { mode: 0o600 });
  };
  const clickAt = async (x, y) => {
    await send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
    await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
    await sleep(250);
  };
  const click = async selector => {
    const point = await ev(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return null;
      const r = el.getBoundingClientRect();
      const x=r.x+r.width/2,y=r.y+r.height/2;
      return r.width && r.height && x>=0 && y>=0 && x<innerWidth && y<innerHeight ? {x,y} : null;
    })()`);
    if (!point) return false;
    await clickAt(point.x, point.y);
    return true;
  };
  const key = async (name, shift = false) => {
    const params = { key: name, code: name, windowsVirtualKeyCode: name === 'Tab' ? 9 : 27, modifiers: shift ? 8 : 0 };
    await send('Input.dispatchKeyEvent', { type: 'keyDown', ...params });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...params });
  };
  const geometry = () => ev(`(() => {
    const rect = selector => {
      const el = document.querySelector(selector);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {x:r.x,y:r.y,width:r.width,height:r.height,right:r.right,bottom:r.bottom};
    };
    const visible = selector => {
      const el = document.querySelector(selector);
      return !!el && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
    };
    return {width:innerWidth,height:innerHeight,pageWidth:document.documentElement.scrollWidth,
      header:rect('.sidebar'),panel:rect('#sidebar-panel'),topbar:rect('.topbar'),
      open:document.querySelector('.sidebar')?.classList.contains('nav-open'),
      locked:document.documentElement.classList.contains('mobile-nav-open'),
      expanded:document.querySelector('[data-nav-toggle]')?.getAttribute('aria-expanded') === 'true',
      foldVisible:visible('[data-side-toggle]'),backdropVisible:visible('.nav-backdrop'),
      mainInert:document.querySelector('#main')?.inert,
      focusedToggle:document.activeElement?.matches('[data-nav-toggle]')};
  })()`);
  const hit = selector => ev(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el) return {present:false};
    const r = el.getBoundingClientRect();
    const point = document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
    return {present:true,width:r.width,height:r.height,inViewport:r.x>=0 && r.y>=0 && r.right<=innerWidth+1 && r.bottom<=innerHeight+1,
      hit:!!point && (el === point || el.contains(point))};
  })()`);
  const closed = state => !state.open && !state.locked && !state.expanded && !state.mainInert && !state.backdropVisible;

  // Exercise the empty login form before importing the private session.
  // No value is read, entered, submitted or captured.
  if (access.required) {
    await viewport(390);
    await navigate('/login');
    const masked = await ev('document.querySelector("#password")?.type === "password"');
    const clicked = await click('[data-auth-reveal]');
    const revealed = await ev(`document.querySelector('#password')?.type === 'text'
      && document.querySelector('[data-eye-off]:not([hidden])') !== null`);
    await click('[data-auth-reveal]');
    check('login: reveal and mask the password field', masked && clicked && revealed && await ev(
      "document.querySelector('#password')?.type === 'password' && document.querySelector('[data-eye]:not([hidden])') !== null"));
    await viewport(768);
    const word = await hit('.auth-brand .word');
    check('login: tablet keeps the brand name', word.width > 0 && word.inViewport);
  }
  for (const cookie of access.cookies) {
    const result = await send('Network.setCookie', cookie);
    if (!result.success) throw new Error('The browser could not import the private access session');
  }
  await send('Page.navigate', { url: base + '/login' });
  await until("document.readyState === 'complete' && location.origin !== 'null'");
  await ev("document.cookie='hd_lang=zh;path=/;max-age=31536000'; localStorage.setItem('huntdeck-theme','dark')");
  const authState = await ev(`(async () => {
    const bare = await fetch('/api/v1/status', {credentials:'omit', redirect:'manual'});
    const signed = await fetch('/api/v1/status', {credentials:'include', redirect:'manual'});
    const payload = signed.status === 200 ? await signed.json().catch(() => null) : null;
    return {bare:bare.status, signed:signed.status, valid:!!payload && typeof payload.version === 'string' && Array.isArray(payload.last_polls)};
  })()`);
  assertAccessSession(access.required, authState);
  for (const width of widths) {
    await viewport(width);
    await navigate('/');
    const before = await geometry();
    check(`${width}: closed page fits viewport`, before.pageWidth <= width + 1, { pageWidth: before.pageWidth, viewport: width });
    await screenshot(`home-${width}-closed`);
    if (width >= 700) {
      check(`${width}: no mobile overlay`, closed(before));
      if (width <= 1100) {
        check(`${width}: redundant fold button hidden`, !before.foldVisible);
        // An icon can overflow an 8px-wide link and look clickable while
        // the section toggle takes the rest of the rail.
        for (const section of ['system', 'integrations']) {
          const link = await hit(`.nav-group-link[href="/${section}"]`);
          check(`${width}: ${section} gets a full icon target`, link.hit && link.width >= 40, link);
        }
      }
      continue;
    }
    await click('[data-nav-toggle]');
    const opened = await geometry();
    check(`${width}: menu opened`, opened.open && opened.expanded);
    check(`${width}: no header shift or page overflow`, Math.abs(opened.header.height - before.header.height) <= 1 && opened.pageWidth <= width + 1,
      { closedHeight: before.header.height, openHeight: opened.header.height, pageWidth: opened.pageWidth });
    check(`${width}: panel stays inside viewport`, opened.panel && opened.panel.width > 0 && opened.panel.x >= 0 && opened.panel.right <= width + 1 && opened.panel.y >= 0 && opened.panel.bottom <= opened.height + 1,
      { panel: opened.panel });
    check(`${width}: redundant fold button hidden`, !opened.foldVisible);
    const first = await hit('#main-nav > a');
    check(`${width}: first link is visible and not covered`, first.present && first.hit && first.inViewport, first);
    check(`${width}: menu button has 44px touch target`, (await hit('[data-nav-toggle]')).height >= 44);
    const links = await ev(`Array.from(document.querySelectorAll('#main-nav a, #main-nav .nav-group-toggle')).filter(el=>el.getClientRects().length).map(el=>({width:el.getBoundingClientRect().width,height:el.getBoundingClientRect().height}))`);
    check(`${width}: navigation touch targets are at least 44px`, links.length > 0 && links.every(r=>r.width >= 44 && r.height >= 44));
    await screenshot(`home-${width}-menu`);
    await ev("{const panel=document.querySelector('#sidebar-panel');if(panel) panel.scrollTop=panel.scrollHeight;}");
    await sleep(150);
    const footer = await hit('.lang-switch button:not(:disabled)');
    check(`${width}: language action is reachable and 44px high`, footer.present && footer.hit && footer.inViewport && footer.height >= 44, footer);
    const logout = await hit('.sign-out button');
    if (logout.present) check(`${width}: sign out is reachable and 44px high`, logout.hit && logout.inViewport && logout.height >= 44, logout);
    else skip(`${width}: sign out absent without access password`);
    await screenshot(`home-${width}-menu-footer`);
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await sleep(180);
    const escaped = await geometry();
    check(`${width}: Escape closes and restores focus`, closed(escaped) && escaped.focusedToggle);
    await click('[data-nav-toggle]');
    // A genuine hit outside the panel: do not invoke backdrop.click() and hide a layering defect.
    const shade = await ev(`(() => { const el=document.querySelector('.nav-backdrop'); if(!el)return null;
      for(const p of [{x:2,y:innerHeight/2},{x:innerWidth/2,y:innerHeight-2}]) {
        if(document.elementFromPoint(p.x,p.y)===el) return p;
      } return null; })()`);
    if (shade) await clickAt(shade.x, shade.y);
    check(`${width}: backdrop closes menu`, Boolean(shade) && closed(await geometry()));
    if (!closed(await geometry())) {
      await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    }
    await click('[data-nav-toggle]');
    await ev("{const panel=document.querySelector('#sidebar-panel');if(panel) panel.scrollTop=0;window.__mobileAuditSidebar=document.querySelector('.sidebar');}");
    await click('#main-nav a[href="/queue"]');
    const arrived = await until("location.pathname === '/queue' && document.body.dataset.page === 'queue'");
    const pjaxClosed = await geometry();
    check(`${width}: PJAX navigation preserves shell and clears modal state`, arrived && closed(pjaxClosed) && await ev("window.__mobileAuditSidebar === document.querySelector('.sidebar')"));
    check(`${width}: PJAX navigation leaves focus on the visible menu button`, pjaxClosed.focusedToggle && (await hit('[data-nav-toggle]')).inViewport);
    await click('[data-nav-toggle]');
    await viewport(768);
    check(`${width}: resizing to tablet clears mobile menu state`, closed(await geometry()));
    await viewport(width);
    check(`${width}: resizing back stays closed`, closed(await geometry()));

    await navigate('/programs?q=zzzznomatch-mobile-audit');
    const empty = await geometry();
    check(`${width}: empty results render without overflow`, empty.pageWidth <= width + 1 && await ev("!!document.querySelector('.empty-state')"));
    await screenshot(`programs-${width}-empty`);
    await navigate('/email');
    const mail = await geometry();
    check(`${width}: email page fits viewport`, mail.pageWidth <= width + 1);
    if (await ev("!!document.querySelector('.mail-intro')")) check(`${width}: unconfigured mail state is visible`, (await hit('.mail-intro')).present);
    else skip(`${width}: unconfigured mail state unavailable on configured instance`);
    await screenshot(`email-${width}`);
  }

  // These branches are browser-only fixtures: they change presentation in this
  // disposable tab, never application configuration or stored program data.
  for (const scenario of [
    { name: 'landscape', width: 667, height: 375, lang: 'zh', fs: '' },
    { name: 'zh-xl', width: 320, height: 740, lang: 'zh', fs: 'xl' },
    { name: 'en', width: 320, height: 740, lang: 'en', fs: '' },
  ]) {
    const { name, width, height, lang, fs } = scenario;
    await viewport(width, height);
    await ev(`document.cookie='hd_lang=${lang};path=/;max-age=31536000'; localStorage.setItem('huntdeck-fs',${JSON.stringify(fs)})`);
    await navigate('/');
    check(`${name}: closed page fits viewport`, (await geometry()).pageWidth <= width + 1);
    await click('[data-nav-toggle]');
    const openState = await geometry();
    const firstLink = await hit('#main-nav > a');
    check(`${name}: menu fits and first link is uncovered`, openState.open && openState.panel && openState.panel.y >= 0 && openState.panel.bottom <= height + 1 && openState.pageWidth <= width + 1 && firstLink.hit,
      { panel: openState.panel, pageWidth: openState.pageWidth });
    await screenshot(`${name}-menu`);
    for (const section of ['system', 'integrations']) {
      const selector = `[data-nav-toggle-section="${section}"]`;
      await ev(`document.querySelector(${JSON.stringify(selector)})?.scrollIntoView({block:'center',behavior:'instant'})`);
      if (await ev(`document.querySelector(${JSON.stringify(selector)})?.getAttribute('aria-expanded') !== 'true'`)) await click(selector);
      check(`${name}: ${section} section opens`, await ev(`document.querySelector(${JSON.stringify(selector)})?.getAttribute('aria-expanded') === 'true' && !document.querySelector('#nav-sec-${section}')?.hidden`));
    }
    await ev("document.querySelector('#nav-sec-integrations a:last-child')?.scrollIntoView({block:'center',behavior:'instant'})");
    const lastLink = await hit('#nav-sec-integrations a:last-child');
    check(`${name}: expanded final navigation link is reachable`, lastLink.present && lastLink.hit && lastLink.inViewport, lastLink);
    await ev("{const p=document.querySelector('#sidebar-panel');if(p)p.scrollTop=p.scrollHeight;}");
    const endAction = await hit('.lang-switch button:not(:disabled)');
    check(`${name}: expanded menu footer remains reachable`, endAction.hit && endAction.inViewport && endAction.height >= 44, endAction);
    await screenshot(`${name}-expanded-footer`);

    // Traverse past the number of focusable sidebar elements in both directions:
    // a containment check alone after one Tab would miss a broken wrap boundary.
    const focusCount = await ev("[...document.querySelectorAll('.sidebar a[href], .sidebar button:not(:disabled)')].filter(el=>el.tabIndex>=0 && el.getClientRects().length).length");
    for (const backwards of [false, true]) {
      await ev("document.querySelector('[data-nav-toggle]').focus({preventScroll:true})");
      let contained = focusCount > 0, moved = false;
      for (let step = 0; step < focusCount + 2; step++) {
        await key('Tab', backwards);
        const focus = await ev("({inside:!!document.querySelector('.sidebar')?.contains(document.activeElement),toggle:document.activeElement?.matches('[data-nav-toggle]')})");
        contained = contained && focus.inside;
        moved = moved || !focus.toggle;
      }
      check(`${name}: ${backwards ? 'Shift+Tab' : 'Tab'} wraps inside navigation`, contained && moved);
    }
    await key('Escape');
    check(`${name}: keyboard exit releases background`, closed(await geometry()));

    // Force enough page height even on an empty fixture, then open from a real
    // scrolled position. The measurement includes preparation so a no-op scroll
    // can never make this check pass.
    await navigate('/');
    await ev("{const pad=document.createElement('div');pad.id='mobile-audit-scroll-pad';pad.style.height='1600px';pad.setAttribute('aria-hidden','true');document.querySelector('.page').append(pad);window.scrollTo({top:320,behavior:'instant'});}");
    const scrollBefore = await ev('window.scrollY');
    const openedAfterScroll = await click('[data-nav-toggle]');
    const actuallyOpened = (await geometry()).open;
    await key('Escape');
    const scrollAfter = await ev('window.scrollY');
    check(`${name}: opening after scroll restores exact position`, scrollBefore > 200 && openedAfterScroll && actuallyOpened && Math.abs(scrollAfter - scrollBefore) <= 1 && closed(await geometry()),
      { scrollBefore, scrollAfter });
    await ev("document.getElementById('mobile-audit-scroll-pad')?.remove(); window.scrollTo({top:0,behavior:'instant'})");

    for (const state of ['polling', 'reload']) {
      await ev(`document.querySelector('[data-poll-watch]').hidden=${state !== 'polling'}; document.querySelector('[data-reload-hint]').hidden=${state !== 'reload'}`);
      const search = await hit('#omni');
      const hint = await hit(state === 'polling' ? '[data-poll-watch]' : '[data-reload-hint]');
      // 160px leaves a usable text area after the search icon and padding.
      check(`${name}: ${state} hint leaves a usable search field`, search.width >= 160 && search.hit && search.inViewport && hint.hit && hint.inViewport && (await geometry()).pageWidth <= width + 1,
        { searchWidth: search.width, hintWidth: hint.width });
      await screenshot(`${name}-${state}`);
    }
  }

  // Pages with additional toolbar actions must give search its own line rather
  // than shrinking it to an unusable sliver at the narrowest supported width.
  await viewport(320, 740);
  for (const mode of [{ name: 'zh', lang: 'zh', fs: '' }, { name: 'zh-xl', lang: 'zh', fs: 'xl' }, { name: 'en', lang: 'en', fs: '' }]) {
    await ev(`document.cookie='hd_lang=${mode.lang};path=/;max-age=31536000';localStorage.setItem('huntdeck-fs',${JSON.stringify(mode.fs)})`);
    for (const page of ['programs', 'reports']) {
      await navigate('/' + page);
      const search = await hit('#omni');
      const toolbar = await ev(`Array.from(document.querySelectorAll('.tb-right .tb-btn, .tb-right .theme-toggle')).filter(el=>el.getClientRects().length).map(el=>{
        const r=el.getBoundingClientRect(),p=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
        return {width:r.width,height:r.height,inViewport:r.x>=0 && r.y>=0 && r.right<=innerWidth+1 && r.bottom<=innerHeight+1,hit:!!p&&(el===p||el.contains(p))};
      })`);
      check(`${page}-320-${mode.name}: search remains at least 180px wide`, search.width >= 180 && search.hit && search.inViewport, { searchWidth: search.width });
      check(`${page}-320-${mode.name}: toolbar controls have 44px touch targets`, toolbar.length >= 2 && toolbar.every(r=>r.width >= 44 && r.height >= 44 && r.inViewport && r.hit), { controls: toolbar });
      check(`${page}-320-${mode.name}: page has no horizontal overflow`, (await geometry()).pageWidth <= 321);
      await screenshot(`${page}-320-${mode.name}-toolbar`);
    }
  }

  // Floating toolbars have their own geometry: a 44px trigger can move a
  // right-aligned popup off screen even while its parent row fits perfectly.
  await ev("document.cookie='hd_lang=zh;path=/;max-age=31536000';localStorage.removeItem('huntdeck-fs')");
  for (const scenario of [
    { name: 'columns-320', width: 320, height: 740, path: '/programs', toggle: '[data-colpick-toggle]', panel: '.colpick .menu', last: '[data-colpick-reset]' },
    { name: 'theme-320', width: 320, height: 740, path: '/programs', toggle: '[data-theme-toggle]', panel: '.tm-pop', last: '.tm-pals label:last-child' },
    { name: 'theme-landscape', width: 667, height: 375, path: '/', toggle: '[data-theme-toggle]', panel: '.tm-pop', last: '.tm-pals label:last-child' },
  ]) {
    const { name, width, height, path, toggle, panel, last } = scenario;
    await viewport(width, height);
    await navigate(path);
    if (!await click(toggle)) {
      // An empty program fixture has no table and therefore no column picker.
      // It cannot establish the popup's correctness or be called a regression.
      skip(`${name}: popup unavailable on this fixture`);
      continue;
    }
    const pop = await ev(`(() => {
      const el=document.querySelector(${JSON.stringify(panel)}),r=el?.getBoundingClientRect();
      return r?{x:r.x,y:r.y,right:r.right,bottom:r.bottom,width:r.width,height:r.height,scrollHeight:el.scrollHeight,clientHeight:el.clientHeight}:null;
    })()`);
    check(`${name}: popup stays inside viewport`, pop && pop.width > 0 && pop.height > 0 && pop.x >= 0 && pop.y >= 0 && pop.right <= width + 1 && pop.bottom <= height + 1 && (await geometry()).pageWidth <= width + 1, { panel: pop });
    await screenshot(`${name}-popup`);
    await ev(`{const el=document.querySelector(${JSON.stringify(panel)});if(el)el.scrollTop=el.scrollHeight;}`);
    const bottom = await hit(last);
    check(`${name}: last popup action is reachable`, bottom.present && bottom.hit && bottom.inViewport, bottom);
    await screenshot(`${name}-popup-bottom`);
    await key('Escape');
  }

  // A label can be visible and hit-test correctly but still close the menu
  // on pointer-down, before the click reaches its radio.
  await viewport(390);
  await navigate('/');
  await click('[data-theme-toggle]');
  const choseLight = await click('.tm-modes label:has(input[value="light"])');
  check('theme: clicking a mode applies it', choseLight && await ev(
    'document.documentElement.dataset.theme === "light" && document.querySelector(".tm-modes input:checked").value === "light"'));
  const choseNord = await click('.tm-pals label:has(input[value="nord"])');
  check('theme: clicking a palette applies it', choseNord && await ev(
    'document.documentElement.dataset.palette === "nord" && document.querySelector(".tm-pals input:checked").value === "nord"'));
  await key('Escape');
  await navigate('/programs');
  check('theme: mode and palette survive navigation', await ev(
    'document.documentElement.dataset.theme === "light" && document.documentElement.dataset.palette === "nord"'));
  // Navigate using the jump dialog, not an artificial visit to the expected URL.
  await viewport(1280);
  await send('Input.dispatchKeyEvent', {type:'keyDown',key:'k',code:'KeyK',modifiers:2,windowsVirtualKeyCode:75});
  await send('Input.dispatchKeyEvent', {type:'keyUp',key:'k',code:'KeyK',modifiers:2,windowsVirtualKeyCode:75});
  check('jump: keyboard opens the page picker with search focus',
    await ev('document.activeElement.matches("#jump[open] input")'));
  await send('Input.insertText', {text:'no-page-hd-000'});
  check('jump: an empty match cannot activate a stale page', await ev(
    '!document.querySelector("#jump [role=option]:not([hidden])") && !document.querySelector("#jump input").hasAttribute("aria-activedescendant")'));
  await key('Escape');
  check('jump: Escape returns to the same page',await ev('!document.querySelector("#jump[open]") && location.pathname==="/programs"'));
  await click('[data-jump-open]');
  await send('Input.insertText', {text:'?tab=display'});
  await send('Input.dispatchKeyEvent', { type:'keyDown', key:'Enter', code:'Enter', windowsVirtualKeyCode:13 });
  await send('Input.dispatchKeyEvent', { type:'keyUp', key:'Enter', code:'Enter', windowsVirtualKeyCode:13 });
  check('jump: Enter opens appearance, highlights Preferences and closes the dialog', await until(
    'location.search==="?tab=display" && !!document.querySelector("#theme:not([hidden])") && !document.querySelector("#jump[open]") && document.querySelector("#main-nav a[aria-current=page]")?.getAttribute("href")==="/settings?tab=display"'));
  const selectedPalette = name => ev(`(() => {
    const visible=[...document.querySelectorAll("#theme .palette")].filter(e=>getComputedStyle(e.querySelector(".pal-name .i")).visibility==="visible");
    return visible.length===1 && visible[0].dataset.palette===${JSON.stringify(name)} &&
      document.querySelector("#theme [data-palette-pick]:checked")?.value===${JSON.stringify(name)} &&
      document.querySelector(".tm-pals input:checked")?.value===${JSON.stringify(name)};
  })()`);
  check('theme: exactly one visible check matches both pickers', await selectedPalette('nord'));
  if (await ev('matchMedia("(hover: hover) and (pointer: fine)").matches')) {
    const point = await ev('(() => {const r=document.querySelector(".palette[data-palette=amber]").getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()');
    await send('Input.dispatchMouseEvent',{type:'mouseMoved',...point});
    await sleep(240);
    check('theme: preview does not overwrite the saved palette',await ev(
      'document.documentElement.dataset.palette==="amber" && localStorage.getItem("huntdeck-palette")==="nord"'));
    await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:4,y:4});
    check('theme: leaving the preview restores the selection', await until('document.documentElement.dataset.palette==="nord"'));
  } else skip('theme: hover preview needs a fine pointer');
  await click('#theme .palette[data-palette="amber"]');
  await click('#theme .tm-modes label:has(input[value="system"])');
  check('theme: Settings and the global menu agree after a change', await selectedPalette('amber') &&
    await ev('!document.documentElement.dataset.theme && document.querySelector(".tm-pop input[name=tm-mode]:checked")?.value==="system"'));
  await viewport(320,740);
  check('theme: two columns fit on a small phone and the selected mark remains unique',
    await selectedPalette('amber') && await ev('getComputedStyle(document.querySelector(".palettes")).gridTemplateColumns.split(" ").length===2 && document.documentElement.scrollWidth<=321'));
  await ev("localStorage.setItem('huntdeck-theme','dark');localStorage.removeItem('huntdeck-palette')");

  // Common phone widths between the 320 floor and the 700 breakpoint: Pixel 7
  // portrait (412), compact (360), a wide phone or folded foldable (560) and a
  // landscape phone (667). The bottom dock must be a fixed grid at every one of them
  // and gone on tablet/desktop; it was an unstyled static block from 521px to 700px.
  await ev("document.cookie='hd_lang=zh;path=/;max-age=31536000';localStorage.removeItem('huntdeck-fs')");
  const dockState = () => ev(`(() => {
    const el = document.querySelector('.mob-dock');
    if (!el) return {present:false};
    const cs = getComputedStyle(el), r = el.getBoundingClientRect();
    return {present:true,position:cs.position,display:cs.display,visible:el.getClientRects().length>0,
      bottomGap:Math.abs(innerHeight-r.bottom),width:r.width,viewport:innerWidth,height:r.height};
  })()`);
  for (const [width, height] of [[360, 800], [412, 915], [560, 844], [667, 375], [768, 900], [1280, 900]]) {
    await viewport(width, height);
    await navigate('/');
    const dock = await dockState();
    if (!dock.present) { skip(`${width}: mobile dock absent on this page`); continue; }
    if (width <= 700) {
      check(`${width}: bottom dock is a fixed full-width grid`, dock.position === 'fixed' && dock.display === 'grid' && dock.visible && dock.bottomGap <= 1 && Math.abs(dock.width - dock.viewport) <= 1, dock);
      // The last row of a page must clear the dock instead of hiding behind it.
      const clearance = await ev(`(() => { const p=document.querySelector('.page'); return p ? parseFloat(getComputedStyle(p).paddingBottom) : 0; })()`);
      check(`${width}: page keeps room under the dock`, clearance >= dock.height - 1, { clearance, dock: dock.height });
    } else {
      check(`${width}: bottom dock is hidden`, !dock.visible && dock.display === 'none', dock);
    }
  }

  // The accounts rail sits above its cards on a phone; its desktop sticky offset
  // (72px) once pushed it down over the first card.
  for (const width of [360, 412, 560]) {
    await viewport(width, width === 560 ? 844 : 915);
    await navigate('/settings?tab=accounts');
    const rail = await ev(`(() => {
      const rail=document.querySelector('.acct-rail'), card=document.querySelector('.acct');
      if (!rail || !card) return null;
      const a=rail.getBoundingClientRect(), b=card.getBoundingClientRect(), cs=getComputedStyle(rail);
      return {position:cs.position,railTop:a.top,railBottom:a.bottom,cardTop:b.top,overlap:a.bottom-b.top,pageWidth:document.documentElement.scrollWidth};
    })()`);
    if (!rail) { skip(`${width}: accounts rail or card unavailable on this fixture`); continue; }
    check(`${width}: accounts rail does not overlap the account cards`, rail.position !== 'sticky' && rail.overlap <= 1, rail);
    await screenshot(`accounts-${width}`);
  }

  // The pages a hunter opens first must never scroll sideways at a real phone width.
  for (const width of [360, 412, 560, 667]) {
    await viewport(width, width === 667 ? 375 : width === 360 ? 800 : width === 412 ? 915 : 844);
    for (const path of ['/', '/queue', '/programs', '/settings?tab=accounts']) {
      await navigate(path);
      const g = await geometry();
      check(`${path}-${width}: no horizontal overflow`, g.pageWidth <= width + 1, { pageWidth: g.pageWidth, viewport: width });
      if (width === 412 || width === 560) await screenshot(`${path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'home'}-${width}`);
    }
  }

  await viewport(320, 740);
  await navigate('/_mobile-audit-no-such-page');
  const errorState = await ev(`(() => {
    const box=document.querySelector('.empty-state');
    const heading=box?.querySelector('h2')?.textContent.trim()||'';
    const body=box?.querySelector('p')?.textContent.trim()||'';
    return {chineseHeading:/[\\u4e00-\\u9fff]/.test(heading),chineseMessage:/[\\u4e00-\\u9fff]/.test(body),rawEnglish:/Not Found|Page not found/.test(heading+' '+body),hasReturnLink:!!box?.querySelector('a[href="/"]')};
  })()`);
  check('404-zh: error heading and message are translated', errorState.chineseHeading && errorState.chineseMessage && !errorState.rawEnglish, errorState);
  check('404-zh: error page fits with a return action', errorState.hasReturnLink && (await geometry()).pageWidth <= 321);
  await screenshot('404-zh-320');

  // No-JS fallback uses DOM/CDP inspection because page JavaScript is genuinely
  // disabled before navigation; removing .js alone would not test that path.
  await viewport(320, 740);
  await ev("document.cookie='hd_lang=zh;path=/;max-age=31536000'; localStorage.removeItem('huntdeck-fs')");
  await send('Emulation.setScriptExecutionDisabled', { value: true });
  await send('Page.navigate', { url: base + '/' });
  await sleep(1200);
  const { root: noJSRoot } = await send('DOM.getDocument');
  const nodeFor = async selector => (await send('DOM.querySelector', { nodeId: noJSRoot.nodeId, selector })).nodeId;
  const htmlNode = await nodeFor('html');
  const { attributes } = await send('DOM.getAttributes', { nodeId: htmlNode });
  const classIndex = attributes.indexOf('class');
  const hasJSClass = classIndex >= 0 && attributes[classIndex + 1].split(/\s+/).includes('js');
  let fallbackVisible = false;
  try {
    const firstNode = await nodeFor('#main-nav > a');
    const { model } = await send('DOM.getBoxModel', { nodeId: firstNode });
    const q = model.border;
    const x = (q[0] + q[4]) / 2, y = (q[1] + q[5]) / 2;
    fallbackVisible = model.width > 0 && model.height > 0 && x >= 0 && x < 320 && y >= 0 && y < 740;
  } catch { /* A missing box is a failed observation, not an infrastructure error. */ }
  check('no-js: default navigation remains visible', !hasJSClass && fallbackVisible);
  await screenshot('no-js-320');
  await send('Emulation.setScriptExecutionDisabled', { value: false });
} catch (error) {
  // Never dump browser exception objects, response bodies, URLs or credentials.
  check('audit completed without infrastructure failure', false);
  console.error(error instanceof Error ? error.message : 'Audit failed');
} finally {
  for (const waiter of pending.values()) clearTimeout(waiter.timer);
  ws?.close();
  if (chrome && chrome.exitCode === null) {
    chrome.kill();
    await Promise.race([new Promise(resolve => chrome.once('exit', resolve)), sleep(2000)]);
    if (chrome.exitCode === null) chrome.kill('SIGKILL');
  }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
  const failed = checks.filter(c => c.pass === false).length;
  const passed = checks.filter(c => c.pass === true).length;
  const skipped = checks.filter(c => c.skipped).length;
  await writeFile(join(out, 'report.json'), JSON.stringify({ passed, failed, skipped, checks }, null, 2) + '\n', { mode: 0o600 });
  console.log(`${passed} passed, ${failed} failed, ${skipped} skipped; evidence: ${out}`);
  if (failed) process.exitCode = 1;
}
