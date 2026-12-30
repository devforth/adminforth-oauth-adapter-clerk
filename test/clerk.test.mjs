import test from 'node:test';
import assert from 'node:assert/strict';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import AdminForthAdapterClerkOauth2 from '../dist/index.js';

const DOMAIN = 'https://corp.clerk.accounts.dev';
const { publicKey, privateKey } = await generateKeyPair('RS256');
const clerk = {
  [`${DOMAIN}/.well-known/jwks.json`]: { keys: [await exportJWK(publicKey)] },
};
globalThis.fetch = async (url) => Response.json(clerk[url]);

// what the adapter returns when Clerk gives these claims in the source it reads, the other source has a verified email
async function signIn(useOpenIdConnect, claims) {
  const user = { sub: 'user_1', email: 'admin@corp.com' };
  const verifiedUser = { ...user, email_verified: true };
  const idToken = await new SignJWT(useOpenIdConnect ? { ...user, ...claims } : verifiedUser)
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(DOMAIN)
    .setAudience('client-id')
    .sign(privateKey);
  clerk[`${DOMAIN}/oauth/token`] = { access_token: 'access-token', id_token: idToken };
  clerk[`${DOMAIN}/oauth/userinfo`] = useOpenIdConnect ? verifiedUser : { ...user, ...claims };
  const adapter = new AdminForthAdapterClerkOauth2({
    clientID: 'client-id',
    clientSecret: 'client-secret',
    domain: DOMAIN,
    useOpenIdConnect,
  });
  const { subject, email } = await adapter.getTokenFromCode('code', 'https://admin.example.com/oauth/callback');
  return { subject, email };
}

for (const [source, useOpenIdConnect] of [['ID token', true], ['userinfo', false]]) {
  test(`${source}: a verified email is returned`, async () => {
    assert.deepEqual(await signIn(useOpenIdConnect, { email_verified: true }), { subject: 'user_1', email: 'admin@corp.com' });
  });

  test(`${source}: an email that is not verified is left out`, async () => {
    assert.deepEqual(await signIn(useOpenIdConnect, { email_verified: false }), { subject: 'user_1', email: undefined });
  });

  test(`${source}: an email without the verified flag is left out`, async () => {
    assert.deepEqual(await signIn(useOpenIdConnect, {}), { subject: 'user_1', email: undefined });
  });
}
