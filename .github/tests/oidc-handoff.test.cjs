const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { verify, runDiagnostic, runAndReport } = require('../oidc-handoff.cjs');
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = pair.publicKey.export({ format: 'jwk' });
Object.assign(jwk, { kid: 'key', alg: 'RS256', use: 'sig' });
const repo = 'luminusOS/system-extensions';
const env = { GITHUB_REPOSITORY: repo, GITHUB_REPOSITORY_ID: '1474434141', GITHUB_REF: 'refs/heads/main', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2', GITHUB_SHA: 'a'.repeat(40) };
const claims = { iss: 'https://token.actions.githubusercontent.com', aud: 'luminusos-handoff-diagnostic', iat: 1000, exp: 1100, nbf: 900, repository_id: '1474434141', repository: repo, sub: 'repo:luminusOS@61036387/system-extensions@1474434141:ref:refs/heads/main', ref: 'refs/heads/main', workflow_ref: `${repo}/.github/workflows/nvidia-open-handoff.yml@refs/heads/main`, event_name: 'workflow_dispatch', run_id: '123', run_attempt: '2', sha: env.GITHUB_SHA };
function token(payload, key = pair.privateKey, header = { alg: 'RS256', kid: 'key', typ: 'JWT' }) {
  const enc = x => Buffer.from(JSON.stringify(x)).toString('base64url');
  const input = `${enc(header)}.${enc(payload)}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
}
test('accepts only signed exact configured identity', () => {
  assert.doesNotThrow(() => verify(token(claims), { keys: [jwk] }, env, repo, 1000));
  for (const [field, bad] of Object.entries({ iss:'bad', aud:'bad', exp:1000, nbf:1031, repository_id:'1', repository:'example/other', sub:'bad', ref:'bad', workflow_ref:'bad', event_name:'push', run_id:'124', run_attempt:'1', sha:'b'.repeat(40) })) {
    assert.throws(() => verify(token({ ...claims, [field]: bad }), { keys: [jwk] }, env, repo, 1000), field);
  }
  assert.throws(() => verify(token(claims, other.privateKey), { keys: [jwk] }, env, repo, 1000));
  assert.throws(() => verify(token(claims), { keys: [{ ...jwk, kid: 'rotated' }] }, env, repo, 1000));
  assert.throws(() => verify(token(claims, pair.privateKey, { alg: 'none', kid: 'key' }), { keys: [jwk] }, env, repo, 1000));
  assert.throws(() => verify(token(claims), { keys: [jwk] }, env, 'example/other', 1000));
});
test('key rotation accepts only unique trusted key', () => {
  const rotated = other.publicKey.export({format:'jwk'}); Object.assign(rotated, { kid:'old', alg:'RS256', use:'sig' });
  assert.doesNotThrow(() => verify(token(claims), { keys:[rotated, jwk] }, env, repo, 1000));
  assert.throws(() => verify(token(claims), { keys:[jwk, jwk] }, env, repo, 1000));
});
test('rejects any other repository identity', () => {
  assert.throws(() => verify(token(claims), { keys:[jwk] }, env, 'example/other', 1000));
  const old = 'luminusOS/hardware-support';
  assert.throws(() => verify(token(claims), {keys:[jwk]}, env, old, 1000));
  assert.throws(() => verify(token({...claims, repository:old}), {keys:[jwk]}, env, repo, 1000));
  assert.throws(() => verify(token({...claims, workflow_ref:`${old}/.github/workflows/nvidia-open-handoff.yml@refs/heads/main`}), {keys:[jwk]}, env, repo, 1000));
  assert.throws(() => verify(token({...claims, sub:'repo:luminusOS@61036387/hardware-support@1474434141:ref:refs/heads/main'}), {keys:[jwk]}, env, repo, 1000));
});
test('accepts canonical x5t metadata without using it for key selection', () => {
  const header = {alg:'RS256', kid:'key', typ:'JWT', x5t:'AQ'};
  assert.doesNotThrow(() => verify(token(claims, pair.privateKey, header), {keys:[jwk]}, env, repo, 1000));
  for (const x5t of ['', 'A', 'AB', 'AQ=', 'A+', null, 1, {}])
    assert.throws(() => verify(token(claims, pair.privateKey, {...header, x5t}), {keys:[jwk]}, env, repo, 1000));
  assert.throws(() => verify(token(claims, other.privateKey, header), {keys:[jwk]}, env, repo, 1000));
  assert.throws(() => verify(token(claims, pair.privateKey, {...header, kid:'missing'}), {keys:[jwk]}, env, repo, 1000));
  assert.throws(() => verify(token(claims, pair.privateKey, {...header, extra:'AQ'}), {keys:[jwk]}, env, repo, 1000));
});
test('reports fixed failure categories without exposing untrusted data', async () => {
  const now = Math.floor(Date.now()/1000);
  const valid = {...claims, iat:now, nbf:now, exp:now+100};
  const secret = 'synthetic-sensitive-value';
  const requestEnv = {...env, ACTIONS_ID_TOKEN_REQUEST_URL:'https://runner.actions.githubusercontent.com/oidc',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN:secret};
  const cases = [
    ['token', 'invalid.synthetic-sensitive-value', {keys:[jwk]}],
    ['header', token(valid, pair.privateKey, {alg:'RS256', kid:'key', x5t:''}), {keys:[jwk]}],
    ['key', token(valid, pair.privateKey, {alg:'RS256', kid:'missing'}), {keys:[jwk]}],
    ['signature', token(valid, other.privateKey), {keys:[jwk]}],
    ['time', token({...valid, exp:now}), {keys:[jwk]}],
    ['claims', token({...valid, sub:secret}), {keys:[jwk]}],
  ];
  for (const [category, jwt, jwks] of cases) {
    const logs = [];
    const transport = async url => new Response(JSON.stringify(
      String(url).includes('/.well-known/jwks') ? jwks : {value:jwt}), {status:200});
    assert.equal(await runAndReport(requestEnv, transport, {log:x=>logs.push(x), error:x=>logs.push(x)}), 1);
    assert.deepEqual(logs, [`OIDC diagnostic: refused (${category}).`]);
    assert.ok(!logs.join('').includes(jwt) && !logs.join('').includes(secret));
  }
  const logs = [];
  assert.equal(await runAndReport(requestEnv, async () => {throw new Error(secret);},
    {log:x=>logs.push(x), error:x=>logs.push(x)}), 1);
  assert.deepEqual(logs, ['OIDC diagnostic: refused (request).']);
  const contextLogs = [];
  assert.equal(await runAndReport({...requestEnv, GITHUB_REPOSITORY:secret}, async () => {},
    {log:x=>contextLogs.push(x), error:x=>contextLogs.push(x)}), 1);
  assert.deepEqual(contextLogs, ['OIDC diagnostic: refused (context).']);
});
test('requires the exact ID-bearing subject independently of other claims', () => {
  assert.doesNotThrow(() => verify(token(claims), {keys:[jwk]}, env, repo, 1000));
  for (const sub of [
    'repo:luminusOS/system-extensions:ref:refs/heads/main',
    'repo:luminusOS@61036388/system-extensions@1474434141:ref:refs/heads/main',
    'repo:luminusOS@61036387/system-extensions@1474434142:ref:refs/heads/main',
  ]) assert.throws(() => verify(token({...claims, sub}), {keys:[jwk]}, env, repo, 1000));
});
test('rejects critical or remote-key JOSE extensions and weak RSA keys', () => {
  for (const header of [
    { alg:'RS256', kid:'key', crit:['unknown'], unknown:true },
    { alg:'RS256', kid:'key', jku:'https://example.invalid/keys' },
  ]) assert.throws(() => verify(token(claims, pair.privateKey, header), {keys:[jwk]}, env, repo, 1000));
  const weak = crypto.generateKeyPairSync('rsa', {modulusLength:1024});
  const weakJwk = { ...weak.publicKey.export({format:'jwk'}), kid:'key', alg:'RS256', use:'sig' };
  assert.throws(() => verify(token(claims, weak.privateKey), {keys:[weakJwk]}, env, repo, 1000));
});
test('requires bounded issue time, expiry, and clock skew', () => {
  const valid = {...claims, iat: 1000, exp: 1300, nbf: 1000};
  for (const changes of [
    {iat: undefined}, {iat: '1000'}, {iat: 1031}, {iat: 669},
    {exp: 1000}, {exp: 1601}, {nbf: 1031}, {nbf: -1}, {nbf: 1300}, {exp: 1000, iat: 1000},
  ]) assert.throws(() => verify(token({...valid, ...changes}), {keys:[jwk]}, env, repo, 1000));
  for (const changes of [
    {iat: 1030}, {iat: 670, exp: 1001}, {nbf: 1030}, {exp: 1600},
  ]) assert.doesNotThrow(() => verify(token({...valid, ...changes}), {keys:[jwk]}, env, repo, 1000));
});
test('transport requests only trusted HTTPS endpoints and never logs credentials', async () => {
  const jwt = token({...claims, iat: Math.floor(Date.now()/1000), nbf: Math.floor(Date.now()/1000)-1, exp: Math.floor(Date.now()/1000)+100});
  const credential = 'synthetic-credential-not-real';
  const requestEnv = {...env,
    ACTIONS_ID_TOKEN_REQUEST_URL:'https://runner.actions.githubusercontent.com/oidc',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN:credential};
  const requests = [];
  const fake = async (url, options) => {
    requests.push([String(url), options]);
    return new Response(JSON.stringify(String(url).includes('/.well-known/jwks') ? {keys:[jwk]} : {value:jwt}), {status:200});
  };
  await runDiagnostic(requestEnv, fake);
  assert.equal(requests.length, 2);
  assert.ok(requests.every(([url, opts]) => url.startsWith('https://') && opts.redirect === 'error'));
  assert.ok(requests.some(([url]) => url === 'https://token.actions.githubusercontent.com/.well-known/jwks'));
  for (const url of ['http://runner.actions.githubusercontent.com/x', 'https://evil.test/x',
    'https://runner.actions.githubusercontent.com.evil.test/x', 'https://u@runner.actions.githubusercontent.com/x']) {
    let called = false;
    await assert.rejects(runDiagnostic({...requestEnv, ACTIONS_ID_TOKEN_REQUEST_URL:url}, async () => { called=true; }));
    assert.equal(called, false);
  }
  let called = false;
  await assert.rejects(runDiagnostic({...requestEnv, GITHUB_REPOSITORY:'example/other'}, async () => { called=true; }));
  assert.equal(called, false);
  for (const fakeBad of [
    async () => new Response('', {status:302, headers:{location:'https://evil.test'}}),
    async () => new Response('not json', {status:200}),
    async () => new Response(JSON.stringify({value:jwt,keys:[]}), {status:200}),
    async () => { throw new Error(jwt + credential); },
  ]) {
    const logs = [];
    await runAndReport(requestEnv, fakeBad, {log:x=>logs.push(x), error:x=>logs.push(x)});
    assert.ok(logs.length);
    assert.ok(logs.every(x=>!x.includes(jwt) && !x.includes(credential)));
  }
});
test('missing claims fail closed', () => {
  for (const field of Object.keys(claims)) {
    const partial = {...claims}; delete partial[field];
    assert.throws(() => verify(token(partial), {keys:[jwk]}, env, repo, 1000), field);
  }
});
test('CLI executes its real main with intercepted transport and never prints tokens', () => {
  const now = Math.floor(Date.now()/1000);
  const jwt = token({...claims, iat:now, nbf:now, exp:now+100});
  const credential = 'synthetic-cli-credential';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oidc-main-test-'));
  try {
    for (const valid of [true, false]) {
      const preload = path.join(dir, 'preload.cjs');
      const responses = { jwks: valid ? {keys:[jwk]} : {keys:[]}, token:{value:jwt} };
      fs.writeFileSync(preload, `const fixture=${JSON.stringify(responses)}; global.fetch=async (u,o)=>new Response(JSON.stringify(String(u).includes('/.well-known/jwks')?fixture.jwks:fixture.token),{status:200});`);
      const result = spawnSync(process.execPath, ['--require', preload, path.join(__dirname, '../oidc-handoff.cjs')], {
        env:{...env, ACTIONS_ID_TOKEN_REQUEST_URL:'https://runner.actions.githubusercontent.com/oidc', ACTIONS_ID_TOKEN_REQUEST_TOKEN:credential},
        encoding:'utf8',
      });
      assert.equal(result.status, valid ? 0 : 1);
      assert.ok(!result.stdout.includes(jwt) && !result.stderr.includes(jwt));
      assert.ok(!result.stdout.includes(credential) && !result.stderr.includes(credential));
      assert.match(result.stdout + result.stderr, valid ? /verified/ : /refused/);
    }
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
});
