const crypto = require('node:crypto');

const ISSUER = 'https://token.actions.githubusercontent.com';
const AUDIENCE = 'luminusos-handoff-diagnostic';
const CURRENT_REPOSITORY = 'luminusOS/system-extensions';
const REPOSITORY_ID = '1474434141';
const REF = 'refs/heads/main';
const WORKFLOW = '.github/workflows/nvidia-open-handoff.yml';

class DiagnosticError extends Error {
  constructor(category) {
    super(category);
    this.category = category;
  }
}

function verify(token, jwks, env, repository, now = Math.floor(Date.now() / 1000)) {
  if (repository !== CURRENT_REPOSITORY)
    throw new DiagnosticError('context');
  if (typeof token !== 'string' || token.length > 32768) throw new DiagnosticError('token');
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some(part => !/^[A-Za-z0-9_-]+$/.test(part)))
    throw new DiagnosticError('token');
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw new DiagnosticError('token');
  }
  if (!header || typeof header !== 'object' || Array.isArray(header) ||
      Object.keys(header).some(key => !['alg', 'kid', 'typ', 'x5t'].includes(key)) ||
      header.alg !== 'RS256' || (header.typ !== undefined && header.typ !== 'JWT') ||
      typeof header.kid !== 'string' || !header.kid ||
      (Object.hasOwn(header, 'x5t') &&
       (typeof header.x5t !== 'string' || !/^[A-Za-z0-9_-]+$/.test(header.x5t) ||
        Buffer.from(header.x5t, 'base64url').toString('base64url') !== header.x5t)))
    throw new DiagnosticError('header');
  if (!jwks || !Array.isArray(jwks.keys) || jwks.keys.length > 100) throw new DiagnosticError('key');
  const keys = jwks.keys.filter(key => key.kid === header.kid && key.kty === 'RSA' &&
    key.use === 'sig' && key.alg === 'RS256');
  if (keys.length !== 1) throw new DiagnosticError('key');
  let publicKey;
  try {
    publicKey = crypto.createPublicKey({ key: keys[0], format: 'jwk' });
  } catch {
    throw new DiagnosticError('key');
  }
  if (publicKey.asymmetricKeyDetails.modulusLength < 2048 ||
      publicKey.asymmetricKeyDetails.modulusLength > 8192 ||
      !crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
        publicKey, Buffer.from(parts[2], 'base64url')))
    throw new DiagnosticError('signature');
  if (!claims || typeof claims !== 'object' || Array.isArray(claims))
    throw new DiagnosticError('token');
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) ||
      !Number.isSafeInteger(claims.nbf) || claims.iat < 0 || claims.nbf < 0 ||
      claims.nbf >= claims.exp ||
      claims.exp <= claims.iat || claims.exp <= now ||
      claims.iat > now + 30 || claims.nbf > now + 30 ||
      now - claims.iat > 330 || claims.exp - claims.iat > 600)
    throw new DiagnosticError('time');
  const expected = {
    iss: ISSUER, aud: AUDIENCE, repository_id: REPOSITORY_ID, repository,
    sub: 'repo:luminusOS@61036387/system-extensions@1474434141:ref:refs/heads/main', ref: REF,
    workflow_ref: `${repository}/${WORKFLOW}@${REF}`, event_name: 'workflow_dispatch',
    run_id: env.GITHUB_RUN_ID, run_attempt: env.GITHUB_RUN_ATTEMPT, sha: env.GITHUB_SHA,
  };
  if (env.GITHUB_REPOSITORY !== repository || env.GITHUB_REPOSITORY_ID !== REPOSITORY_ID ||
      env.GITHUB_REF !== REF || env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
      !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID || '') ||
      !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT || '') ||
      !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA || '') ||
      Object.entries(expected).some(([key, value]) => claims[key] !== value))
    throw new DiagnosticError('claims');
}

async function getJson(transport, url, options = {}) {
  const response = await transport(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error('request failed');
  const parts = [];
  let size = 0;
  for await (const part of response.body) {
    size += part.length;
    if (size > 131072) throw new Error('response too large');
    parts.push(part);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}

async function runDiagnostic(env, transport) {
  const repository = CURRENT_REPOSITORY;
  if (env.GITHUB_REPOSITORY !== repository || env.GITHUB_REPOSITORY_ID !== REPOSITORY_ID ||
      env.GITHUB_REF !== REF || env.GITHUB_EVENT_NAME !== 'workflow_dispatch')
    throw new DiagnosticError('context');
  let url;
  try {
    url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  } catch {
    throw new DiagnosticError('context');
  }
  const credential = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (url.protocol !== 'https:' || !url.hostname.endsWith('.actions.githubusercontent.com') ||
      url.username || url.password || url.port || !credential)
    throw new DiagnosticError('context');
  url.searchParams.set('audience', AUDIENCE);
  let response, jwks;
  try {
    [response, jwks] = await Promise.all([
      getJson(transport, url, { headers: { Authorization: `Bearer ${credential}` } }),
      getJson(transport, `${ISSUER}/.well-known/jwks`),
    ]);
  } catch {
    throw new DiagnosticError('request');
  }
  verify(response.value, jwks, env, repository);
}

async function runAndReport(env, transport, output) {
  try {
    await runDiagnostic(env, transport);
    output.log('OIDC diagnostic: verified.');
    return 0;
  } catch (error) {
    const categories = ['context', 'request', 'token', 'header', 'key', 'signature', 'time', 'claims'];
    const category = error instanceof DiagnosticError && categories.includes(error.category)
      ? error.category : 'unexpected';
    output.error(`OIDC diagnostic: refused (${category}).`);
    return 1;
  }
}

if (require.main === module)
  runAndReport(process.env, fetch, console).then(status => { process.exitCode = status; });

module.exports = { verify, runDiagnostic, runAndReport };
