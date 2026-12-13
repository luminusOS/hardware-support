const crypto = require('node:crypto');

const ISSUER = 'https://token.actions.githubusercontent.com';
const AUDIENCE = 'luminusos-handoff-diagnostic';
const CURRENT_REPOSITORY = 'luminusOS/hardware-support';
const REPOSITORY_ID = '1474434141';
const REF = 'refs/heads/main';
const WORKFLOW = '.github/workflows/nvidia-open-handoff.yml';

function verify(token, jwks, env, repository, now = Math.floor(Date.now() / 1000)) {
  if (repository !== CURRENT_REPOSITORY)
    throw new Error('invalid configured identity');
  if (typeof token !== 'string' || token.length > 32768) throw new Error('invalid token');
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some(part => !/^[A-Za-z0-9_-]+$/.test(part)))
    throw new Error('invalid token');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (!header || typeof header !== 'object' || Array.isArray(header) ||
      Object.keys(header).some(key => !['alg', 'kid', 'typ'].includes(key)) ||
      header.alg !== 'RS256' || (header.typ !== undefined && header.typ !== 'JWT') ||
      typeof header.kid !== 'string' || !header.kid)
    throw new Error('invalid header');
  if (!jwks || !Array.isArray(jwks.keys) || jwks.keys.length > 100) throw new Error('invalid keys');
  const keys = jwks.keys.filter(key => key.kid === header.kid && key.kty === 'RSA' &&
    key.use === 'sig' && key.alg === 'RS256');
  if (keys.length !== 1) throw new Error('invalid key');
  const publicKey = crypto.createPublicKey({ key: keys[0], format: 'jwk' });
  if (publicKey.asymmetricKeyDetails.modulusLength < 2048 ||
      publicKey.asymmetricKeyDetails.modulusLength > 8192 ||
      !crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
        publicKey, Buffer.from(parts[2], 'base64url')))
    throw new Error('invalid signature');
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) ||
      !Number.isSafeInteger(claims.nbf) || claims.iat < 0 || claims.nbf < 0 ||
      claims.nbf >= claims.exp ||
      claims.exp <= claims.iat || claims.exp <= now ||
      claims.iat > now + 30 || claims.nbf > now + 30 ||
      now - claims.iat > 330 || claims.exp - claims.iat > 600)
    throw new Error('invalid time');
  const expected = {
    iss: ISSUER, aud: AUDIENCE, repository_id: REPOSITORY_ID, repository,
    sub: 'repo:luminusOS@61036387/hardware-support@1474434141:ref:refs/heads/main', ref: REF,
    workflow_ref: `${repository}/${WORKFLOW}@${REF}`, event_name: 'workflow_dispatch',
    run_id: env.GITHUB_RUN_ID, run_attempt: env.GITHUB_RUN_ATTEMPT, sha: env.GITHUB_SHA,
  };
  if (env.GITHUB_REPOSITORY !== repository || env.GITHUB_REPOSITORY_ID !== REPOSITORY_ID ||
      env.GITHUB_REF !== REF || env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
      !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID || '') ||
      !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT || '') ||
      !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA || '') ||
      Object.entries(expected).some(([key, value]) => claims[key] !== value))
    throw new Error('unexpected identity');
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
    throw new Error('invalid context');
  const url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  const credential = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (url.protocol !== 'https:' || !url.hostname.endsWith('.actions.githubusercontent.com') ||
      url.username || url.password || url.port || !credential)
    throw new Error('invalid request endpoint');
  url.searchParams.set('audience', AUDIENCE);
  const [response, jwks] = await Promise.all([
    getJson(transport, url, { headers: { Authorization: `Bearer ${credential}` } }),
    getJson(transport, `${ISSUER}/.well-known/jwks`),
  ]);
  verify(response.value, jwks, env, repository);
}

async function runAndReport(env, transport, output) {
  try {
    await runDiagnostic(env, transport);
    output.log('OIDC diagnostic: verified.');
    return 0;
  } catch {
    output.error('OIDC diagnostic: refused.');
    return 1;
  }
}

if (require.main === module)
  runAndReport(process.env, fetch, console).then(status => { process.exitCode = status; });

module.exports = { verify, runDiagnostic, runAndReport };
