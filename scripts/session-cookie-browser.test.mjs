import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assertAccessSession, readSessionCookieFile } from './session-cookie.mjs';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

test('native CDP imports the private session and rejects unapplied access changes', { timeout: 30000 }, async t => {
  const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
  if (!existsSync(chromePath)) { t.skip('Chrome is not installed for this local browser check'); return; }
  const directory = await mkdtemp(join(tmpdir(), 'huntdeck-session-browser-'));
  const token = 'v1|1796030400|fixture_nonce.fixture_signature';
  let protectedAccess = true;
  const server = createServer((req, res) => {
    if (req.url === '/api/v1/status') {
      const accepted = !protectedAccess || req.headers.cookie === 'hd_session=' + token;
      res.writeHead(accepted ? 200 : 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(accepted ? { version: 'fixture', last_polls: [] } : { error: 'unauthorized' }));
    } else { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<body>Fixture</body>'); }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const path = join(directory, 'session.cookies');
  await writeFile(path, `# Netscape HTTP Cookie File\n# HuntDeck-Auth-Required: yes\n#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t${Math.floor(Date.now()/1000)+3600}\thd_session\t${token}\n`, { mode: 0o600 });
  const access = await readSessionCookieFile(path, base);
  const profile = join(directory, 'profile');
  const chrome = spawn(chromePath, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profile,
    '--disable-gpu', '--no-first-run', '--disable-background-networking', '--disable-component-update', '--disable-sync', 'about:blank'], { stdio: 'ignore' });
  let ws;
  const pending = new Map();
  try {
    let port;
    for (let i = 0; i < 100; i++) {
      try { port = Number((await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]); break; }
      catch { await sleep(100); }
    }
    assert.ok(port, 'Chrome must expose its native CDP endpoint');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
    ws = new WebSocket(version.webSocketDebuggerUrl);
    let next = 0, session;
    ws.onmessage = event => {
      const message = JSON.parse(event.data), wait = pending.get(message.id);
      if (!wait) return;
      pending.delete(message.id); clearTimeout(wait.timer);
      if (message.error) wait.reject(new Error('CDP request failed'));
      else wait.resolve(message.result);
    };
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++next;
      const timer = setTimeout(() => { pending.delete(id); reject(new Error('CDP timeout')); }, 5000);
      pending.set(id, { resolve, reject, timer });
      ws.send(JSON.stringify({ id, method, params, ...(session ? { sessionId: session } : {}) }));
    });
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    ({ sessionId: session } = await send('Target.attachToTarget', { targetId, flatten: true }));
    await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
    assert.equal((await send('Network.setCookie', access.cookies[0])).success, true);
    await send('Page.navigate', { url: base + '/login' });
    for (let i = 0; i < 50; i++) {
      const result = await send('Runtime.evaluate', { expression: 'location.origin === ' + JSON.stringify(base) + ' && document.readyState === "complete"', returnByValue: true });
      if (result.result?.value) break;
      await sleep(100);
    }
    const observe = async () => {
      const result = await send('Runtime.evaluate', { expression: `(async()=>{
        const bare=await fetch('/api/v1/status',{credentials:'omit'});
        const signed=await fetch('/api/v1/status',{credentials:'include'});
        const payload=signed.status===200?await signed.json():null;
        return {bare:bare.status,signed:signed.status,valid:!!payload&&typeof payload.version==='string'&&Array.isArray(payload.last_polls)};
      })()`, awaitPromise: true, returnByValue: true });
      assert.equal(Boolean(result.exceptionDetails), false, 'browser probe must run');
      return result.result.value;
    };
    assertAccessSession(access.required, await observe());
    protectedAccess = false; // a newly saved password is not active yet
    const pendingState = await observe();
    assert.equal(pendingState.bare, 200);
    assert.throws(() => assertAccessSession(access.required, pendingState));
  } finally {
    for (const item of pending.values()) clearTimeout(item.timer);
    ws?.close(); chrome.kill();
    await Promise.race([new Promise(resolve => chrome.once('exit', resolve)), sleep(2000)]);
    if (chrome.exitCode === null) chrome.kill('SIGKILL');
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  }
});
