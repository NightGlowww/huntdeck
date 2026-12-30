// Exercise the offline record reader without a browser, real files or a network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

const source = await readFile(new URL('../internal/web/static/queue-access.js', import.meta.url), 'utf8');
const {review, valid} = vm.runInNewContext(source + '\nqueueAccessRecord', {
  URL, window: {HuntDeck: {onMount() {}}}, document: {addEventListener() {}},
});
const entry = (url, status = 200, hour = 10) => ({
  startedDateTime: '2024-02-29T' + hour + ':00:00Z',
  request: {url, headers: [{name: 'Example', value: 'discard'}]},
  response: {status, content: {text: 'discard'}},
});
const archive = (...entries) => ({log: {version: '1.2', entries}});
const inspect = (...entries) => review(archive(...entries), 'domain', 'app.example.com');
const page = 'https://app.example.com/home';

test('only the chosen host is eligible, never a wildcard, app, non-web scheme or partial name', () => {
  for (const s of ['https://app.example.com.example.net/', 'https://dev.app.example.com/',
    'https://example.com/', 'https://user@app.example.com/', 'https://app.example.com:8443/',
    'file://app.example.com/home', 'not a URL']) {
    assert.equal(inspect(entry(s)).error, 'missing');
  }
  for (const kind of ['wildcard', 'ios', 'cidr', 'other']) {
    assert.equal(review(archive(entry(page)), kind, 'app.example.com').error, 'unsupported');
  }
  assert.equal(inspect(entry('https://APP.EXAMPLE.COM/a')).result.status, 200);
});

test('URL matching keeps scheme, port, path and query and ignores only the fragment', () => {
  const expected = page + '?view=1#intro';
  const match = url => review(archive(entry(url)), 'url', expected);
  for (const s of [page, page + '?view=2', page + '/?view=1', 'http://app.example.com/home?view=1',
    'https://app.example.com:444/home?view=1']) assert.equal(match(s).error, 'missing');
  assert.equal(match(page + '?view=1#other').result.status, 200);
});

test('the newest observation wins, including refusals and records without an HTTP response', () => {
  const blocked = inspect(entry(page, 403, 12), entry(page, 200, 10));
  assert.equal(blocked.result.status, 403);
  assert.equal(inspect(entry(page, 200), entry(page, 0, 11)).result.status, 0);
  assert.equal(inspect(entry(page, 200), entry(page, 401)).error, 'conflict');
  assert.equal(inspect(entry(page, 200), entry(page, 401), entry(page, 204, 11)).result.status, 204);
  const cached = entry(page, 200, 13);
  cached.response._fromServiceWorker = true;
  assert.equal(inspect(entry(page), cached).error, 'cached');
  assert.equal(inspect({...entry(page), _fromCache: 'disk'}).error, 'cached');
});

test('malformed, undated or future evidence cannot confirm access', () => {
  for (const data of [null, {}, {log: {entries: 'bad'}}]) assert.equal(review(data, 'domain', 'app.example.com').error, 'invalid');
  for (const value of [100, -1, 600, null, '200', 201.5]) assert.equal(inspect(entry(page, value)).error, 'unknown');
  for (const date of [null, 'yesterday', '2100-01-01T00:00:00Z', '2024-03-02T12:30:00', '2024-02-30T10:30:00Z']) {
    assert.equal(inspect({...entry(page), startedDateTime: date}).error, 'unknown', String(date));
  }
});

test('the summary contains no URL, header, response body or arbitrary file data', () => {
  const {result} = inspect(entry(page + '?example=discard'));
  assert.equal(valid(result), true);
  assert.deepEqual(Object.keys(result).sort(), ['at', 'network', 'protocol', 'status']);
  assert(!JSON.stringify(result).includes('discard'));
  assert(!valid({...result, network: 'unknown value'}));
  assert(!valid({...result, protocol: 'invalid'}));
});
