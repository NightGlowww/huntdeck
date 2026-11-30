import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, chmod, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readSessionCookieFile } from './session-cookie.mjs';

const header = '# Netscape HTTP Cookie File\n';
const value = 'v1|1796030400|fixture_nonce.fixture_signature';
const expiry = Math.floor(Date.now() / 1000) + 3600;
const content = (domain = '127.0.0.1', secure = 'FALSE') => `${header}# HuntDeck-Auth-Required: yes\n#HttpOnly_${domain}\tFALSE\t/\t${secure}\t${expiry}\thd_session\t${value}\n`;

test('reads a host-only session and an explicitly open installation', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'huntdeck-cookie-test-'));
  try {
    const path = join(dir, 'cookies');
    await writeFile(path, content(), { mode: 0o600 });
    const got = await readSessionCookieFile(path, 'http://127.0.0.1:8080');
    assert.equal(got.required, true);
    assert.equal(got.cookies[0].name, 'hd_session');
    assert.equal(got.cookies[0].httpOnly, true);
    assert.equal(got.cookies[0].secure, false);
    await writeFile(path, `${header}# HuntDeck-Auth-Required: no\n`);
    assert.deepEqual(await readSessionCookieFile(path, 'http://127.0.0.1:8080'), { required: false, cookies: [] });
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('refuses public files, symlinks, other origins, missing cookies and insecure HTTPS jars', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'huntdeck-cookie-test-'));
  try {
    const path = join(dir, 'cookies');
    await writeFile(path, content(), { mode: 0o600 });
    await assert.rejects(readSessionCookieFile(path, 'http://example.com'));
    await assert.rejects(readSessionCookieFile(path, 'https://127.0.0.1'));
    await chmod(path, 0o644);
    await assert.rejects(readSessionCookieFile(path, 'http://127.0.0.1'));
    await chmod(path, 0o600);
    const link = join(dir, 'link');
    await symlink(path, link);
    await assert.rejects(readSessionCookieFile(link, 'http://127.0.0.1'));
    await writeFile(path, `${header}# HuntDeck-Auth-Required: yes\n`);
    await assert.rejects(readSessionCookieFile(path, 'http://127.0.0.1'), error => !error.message.includes(value));
  } finally { await rm(dir, { recursive: true, force: true }); }
});
