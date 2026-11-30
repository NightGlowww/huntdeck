import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

export function assertAccessSession(required, state) {
  if (!state || state.bare !== (required ? 401 : 200) || state.signed !== 200 || !state.valid) {
    throw new Error('Saved access settings are not active; supply a current --cookie-file');
  }
}

// Read only HuntDeck's host-bound, private Netscape session format. Error text
// never includes the file contents, cookie value or URL supplied by a caller.
export async function readSessionCookieFile(path, base) {
  let file;
  try {
    const target = new URL(base);
    if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) throw new Error();
    file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    const info = await file.stat();
    if (!info.isFile() || (info.mode & 0o077) !== 0 || info.size > 16384) throw new Error();
    const text = await file.readFile('utf8');
    if (Buffer.byteLength(text) > 16384 || !text.startsWith('# Netscape HTTP Cookie File\n')) throw new Error();
    let required;
    const cookies = [];
    for (const line of text.split(/\r?\n/)) {
      if (line.startsWith('# HuntDeck-Auth-Required:')) {
        if (required !== undefined || !/^# HuntDeck-Auth-Required: (yes|no)$/.test(line)) throw new Error();
        required = line.endsWith(' yes');
        continue;
      }
      if (!line || (line.startsWith('#') && !line.startsWith('#HttpOnly_'))) continue;
      const fields = line.replace(/^#HttpOnly_/, '').split('\t');
      if (fields.length !== 7) throw new Error();
      const [domain, subdomains, cookiePath, secure, expires, name, value] = fields;
      const hostname = target.hostname.replace(/^\[|\]$/g, '');
      if (domain.toLowerCase() !== hostname.toLowerCase() || subdomains !== 'FALSE' || cookiePath !== '/' || !['TRUE', 'FALSE'].includes(secure) || name !== 'hd_session') throw new Error();
      if ((secure === 'TRUE') !== (target.protocol === 'https:') || !/^\d+$/.test(expires) || Number(expires) <= Date.now() / 1000) throw new Error();
      if (!/^v1\|\d+\|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) throw new Error();
      cookies.push({ name, value, url: new URL('/', target).href, path: '/', secure: secure === 'TRUE', httpOnly: true, sameSite: 'Lax', expires: Number(expires) });
    }
    if (required === undefined || cookies.length !== Number(required)) throw new Error();
    return { required, cookies };
  } catch {
    throw new Error('A private, current HuntDeck cookie file for this origin is required');
  } finally {
    await file?.close();
  }
}
