/**
 * Unit tests: operator and principal (broker SPEC-002). register() sends
 * principal_name and acts_for; claim status, handshake results, receipts and
 * local consent verification carry the parties. No network: fetch is stubbed.
 */

import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rm } from 'node:fs/promises';
import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { jest } from '@jest/globals';
import * as jose from 'jose';
import { ParafeClient, ForbiddenError, decodeReceipt } from '../src/index.js';
import { mapBrokerError } from '../src/errors.js';
import { encryptCredentials } from '../src/credentials.js';
import type { StoredCredentials } from '../src/types.js';

const agentKeys = generateKeyPairSync('ed25519');
const CREDS: StoredCredentials = {
  agentId: 'prf_agent_alex01',
  agentName: 'alex-assistant',
  credential: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwcmZfYWdlbnRfYWxleDAxIn0.sig',
  publicKey: agentKeys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  privateKey: agentKeys.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  issuedAt: '2026-09-28T00:00:00.000Z',
  expiresAt: '2099-01-01T00:00:00.000Z',
};
const CLAIM = { claim_url: 'https://platform.parafe.ai/claim?code=7KQ2-M9XD-4H', code: '7KQ2-M9XD-4H', expires_at: '2026-09-30T12:30:00.000Z' };

let calls: { url: string; method: string; headers: Record<string, string>; body?: string }[] = [];
let respond: (url: string) => { status: number; body: unknown } = () => ({ status: 200, body: {} });
const realFetch = globalThis.fetch;

beforeEach(() => {
  calls = [];
  globalThis.fetch = jest.fn(async (url: unknown, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', headers: (init?.headers ?? {}) as Record<string, string>, body: init?.body as string | undefined });
    const { status, body } = respond(String(url));
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
});
afterAll(() => {
  globalThis.fetch = realFetch;
});

async function clientWithCredentials(apiKey?: string): Promise<ParafeClient> {
  const file = join(tmpdir(), `parafe-claim-test-${Date.now()}-${Math.random().toString(36).slice(2)}.enc`);
  const client = new ParafeClient({ brokerUrl: 'https://broker.test', apiKey, retries: 0 });
  try {
    await encryptCredentials(file, CREDS, 'pass');
    await client.loadCredentials(file, 'pass');
  } finally {
    await rm(file, { force: true });
  }
  return client;
}

async function proofClaims(headers: Record<string, string>) {
  const { payload } = await jose.jwtVerify(headers['Parafe-PoP'], createPublicKey(agentKeys.privateKey), { typ: 'parafe-pop+jwt' });
  return payload;
}

describe('operator and principal (SPEC-002)', () => {
  it('register() sends principal_name and acts_for, and maps the parties', async () => {
    respond = () => ({ status: 201, body: {
      agent_id: 'prf_agent_u1', agent_name: 'assistant-u1', identity_assurance: 'registered', verification_tier: 'unverified',
      principal_name: 'Platform user', principal_type: 'external', principal_id: null, principal_ref: 'user-8f3a',
      operator_type: 'org', operator_id: 'prf_org_p', credential: 'x.y.z', issued_at: 'now', expires_at: 'later',
    } });
    const client = new ParafeClient({ brokerUrl: 'https://broker.test', apiKey: 'prf_key_live_org', retries: 0 });
    const r = await client.register({ name: 'assistant-u1', type: 'personal', principalName: 'Platform user', actsFor: { ref: 'user-8f3a' } });
    const body = JSON.parse(calls[0].body as string);
    expect(body).toMatchObject({ principal_name: 'Platform user', acts_for: { ref: 'user-8f3a' } });
    expect(body).not.toHaveProperty('owner');
    expect(r).toMatchObject({ operatorType: 'org', operatorId: 'prf_org_p', principalType: 'external', principalId: null, principalRef: 'user-8f3a' });
  });

  it('register() without actsFor sends no acts_for', async () => {
    respond = () => ({ status: 201, body: { agent_id: 'prf_agent_x', agent_name: 'x', identity_assurance: 'self_registered', verification_tier: 'unverified', credential: 'x.y.z', issued_at: 'now', expires_at: 'later' } });
    const client = new ParafeClient({ brokerUrl: 'https://broker.test', retries: 0 });
    const r = await client.register({ name: 'x-agent', type: 'personal', principalName: 'Alex' });
    expect(JSON.parse(calls[0].body as string)).not.toHaveProperty('acts_for');
    expect(r).toMatchObject({ operatorType: null, operatorId: null, principalType: null, principalId: null, principalRef: null });
  });

  it('getClaimStatus() maps principal and operator fields', async () => {
    respond = () => ({ status: 200, body: {
      claimed: false, operator_type: 'org', operator_id: 'prf_org_p', principal_type: 'external', principal_ref: 'user-8f3a',
      identity_assurance: 'registered', verification_tier: 'unverified', principal_tier: null, credential_current: true, registered_at: '2026-10-01T00:00:00.000Z',
    } });
    const client = await clientWithCredentials();
    expect(await client.getClaimStatus()).toEqual({
      claimed: false, operatorType: 'org', operatorId: 'prf_org_p', principalType: 'external', principalRef: 'user-8f3a',
      identityAssurance: 'registered', verificationTier: 'unverified', principalTier: null, credentialCurrent: true, registeredAt: '2026-10-01T00:00:00.000Z',
    });
  });

  it('getClaimStatus() has no principal email (removed 2026-10-09), even from an older broker', async () => {
    respond = () => ({ status: 200, body: {
      claimed: true, operator_type: null, operator_id: null, principal_type: 'personal', principal_ref: null, identity_assurance: 'claimed',
      verification_tier: 'email_verified', principal_tier: 'email_verified', credential_current: true, registered_at: 'r',
      principal_email: 'alex@example.com', principal_email_verified: true,
    } });
    const client = await clientWithCredentials();
    const s = await client.getClaimStatus();
    expect(s).not.toHaveProperty('principalEmail');
    expect(s).not.toHaveProperty('principalEmailVerified');
    expect(s).not.toHaveProperty('ownerEmail');
  });
});

describe('who is responsible for the other agent (SPEC-005)', () => {
  const clinic = { type: 'org', id: 'prf_org_clinic', tier: 'domain_verified', domain: 'clinic.example' };
  const raw = {
    principal: { type: 'external', ref: 'u42', level: 'vouched', method: 'operator', vouched_by: { type: 'org', id: 'prf_org_p', domain: 'platform.example' } },
    roles: {
      provider: { source: 'org', id: 'prf_prov_p', org_id: 'prf_org_p', type: 'org', tier: 'domain_verified', level: 'registered', status: 'active', domain: 'platform.example' },
      deployer: null,
      accountable_party: { role: 'provider', id: 'prf_prov_p', level: 'domain_verified', enrolled: true, domain: 'platform.example' },
    },
    targetPrincipal: { type: 'org', id: clinic.id, level: 'claimed', method: 'registered', domain: clinic.domain },
    targetRoles: { provider: null, deployer: clinic, accountable_party: { role: 'deployer', level: 'domain_verified', ...clinic } },
  };
  const expected = {
    initiatorPrincipal: { type: 'external', ref: 'u42', level: 'vouched', method: 'operator', vouchedBy: { type: 'org', id: 'prf_org_p', domain: 'platform.example' } },
    targetPrincipal: raw.targetPrincipal,
    initiatorRoles: {
      provider: { source: 'org', id: 'prf_prov_p', orgId: 'prf_org_p', type: 'org', tier: 'domain_verified', level: 'registered', status: 'active', domain: 'platform.example' },
      deployer: null,
      accountableParty: raw.roles.accountable_party,
    },
    targetRoles: { provider: null, deployer: clinic, accountableParty: { role: 'deployer', level: 'domain_verified', ...clinic } },
  };
  const claims = { initiator_principal: raw.principal, target_principal: raw.targetPrincipal, initiator_roles: raw.roles, target_roles: raw.targetRoles };

  const broker = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwks = { keys: [{ ...(broker.publicKey.export({ format: 'jwk' }) as { kty: string; crv: string; x: string; y: string }), kid: 'b1', alg: 'ES256' }] };
  const token = (extra: Record<string, unknown>) =>
    new jose.SignJWT({ token_type: 'consent', scope: 's', permissions: ['read'], exclusions: [], session_id: 'sess_1', sub: 'prf_agent_other', target_agent_id: CREDS.agentId, ...extra })
      .setProtectedHeader({ alg: 'ES256', kid: 'b1' }).setIssuer('parafe-trust-broker').setIssuedAt().setExpirationTime('5m').sign(broker.privateKey);

  it('verifyConsentLocally() returns them from a verified token, and refuses a changed one', async () => {
    const client = await clientWithCredentials();
    const jwt = await token(claims);
    expect(await client.verifyConsentLocally(jwt, jwks)).toMatchObject({ valid: true, ...expected });
    const [h, p, sig] = jwt.split('.');
    const forged = Buffer.from(Buffer.from(p, 'base64url').toString().replaceAll('platform.example', 'someone.example')).toString('base64url');
    await expect(client.verifyConsentLocally(`${h}.${forged}.${sig}`, jwks)).rejects.toMatchObject({ code: 'invalid_signature' });
  });

  it('a claim that is missing or malformed reads as absent', async () => {
    const client = await clientWithCredentials();
    const none = { role: null, level: 'none' };
    for (const c of [
      {},
      { initiator_principal: 'claimed', initiator_roles: { provider: null, deployer: null, accountable_party: {} } },
      // A malformed provider must not read as "no provider".
      { initiator_principal: { level: 'claimed', domain: ['clinic.example'] }, initiator_roles: { provider: { origin: 'https://blocked.example' }, deployer: null, accountable_party: none } },
      { initiator_principal: { level: 'vouched', vouched_by: 'org' } },
      { initiator_roles: { provider: null, deployer: { type: 'org', id: 'prf_org_1', domain: ['clinic.example'] }, accountable_party: none } },
    ]) {
      const r = await client.verifyConsentLocally(await token(c), jwks);
      expect(r.valid).toBe(true);
      expect(r).not.toHaveProperty('initiatorPrincipal');
      expect(r).not.toHaveProperty('initiatorRoles');
    }
  });

  it("an approved mandate doesn't turn a stated ref into a proven one: type stays 'stated'", async () => {
    const client = await clientWithCredentials();
    const principal = { type: 'stated', ref: 'clinic.example', level: 'approved', method: 'stated', approved_by: 'ap2_mandate' };
    expect((await client.verifyConsentLocally(await token({ initiator_principal: principal }), jwks)).initiatorPrincipal)
      .toEqual({ type: 'stated', ref: 'clinic.example', level: 'approved', method: 'stated', approvedBy: 'ap2_mandate' });
  });

  it('verifyConsent() returns them only when the broker says the token is valid', async () => {
    const client = await clientWithCredentials();
    const consentToken = await token(claims);
    respond = () => ({ status: 200, body: { valid: true, permitted: true, action: 'read', session_id: 'sess_1' } });
    expect(await client.verifyConsent({ consentToken, action: 'read', sessionId: 'sess_1' })).toMatchObject({ valid: true, ...expected });
    respond = () => ({ status: 200, body: { valid: false, permitted: false, action: 'read', session_id: 'sess_1' } });
    expect(await client.verifyConsent({ consentToken, action: 'read', sessionId: 'sess_1' })).not.toHaveProperty('initiatorRoles');
  });

  it('completeHandshake() returns them, and decodeReceipt() has them per participant', async () => {
    respond = () => ({ status: 200, body: {
      handshake_id: 'hs_1',
      session: { session_id: 'sess_1', initiator: { principal: raw.principal, roles: raw.roles }, target: { principal: raw.targetPrincipal, roles: raw.targetRoles } },
      consent_token: { token: 't', scope: 's', permissions: [], exclusions: [], authorization: { modality: 'autonomous' }, session_id: 'sess_1', issued_at: '', expires_at: '' },
    } });
    const client = await clientWithCredentials();
    expect(await client.completeHandshake({ handshakeId: 'hs_1', challengeNonce: 'ab'.repeat(32) })).toMatchObject(expected);

    const receipt = await new jose.SignJWT({ participants: { initiator: { agent_id: 'a', principal: raw.principal, roles: raw.roles }, target: { agent_id: 'b' } } })
      .setProtectedHeader({ alg: 'ES256' }).sign(broker.privateKey);
    const { initiator, target } = decodeReceipt(receipt).participants;
    expect(initiator).toMatchObject({ principal: expected.initiatorPrincipal, roles: expected.initiatorRoles });
    expect(target).not.toHaveProperty('roles');
  });

  it('handshake() and escalateScope() send who the agent acts for, only when given', async () => {
    const client = await clientWithCredentials();
    respond = () => ({ status: 200, body: { handshake_id: 'hs_1', session_id: 'sess_1', consent_token: { token: 't', authorization: { modality: 'autonomous' } } } });
    const base = { targetAgentId: 'prf_agent_t', scope: 's', permissions: ['read'] };
    await client.handshake({ ...base, principal: { ref: 'u42' } });
    await client.escalateScope({ ...base, sessionId: 'sess_1', principal: { ref: 'u42' } });
    await client.handshake(base);
    expect(calls.map((c) => JSON.parse(c.body as string).principal)).toEqual([{ ref: 'u42' }, { ref: 'u42' }, undefined]);
  });

  it('a refusal says what the scope requires and who is responsible for the agent', () => {
    const levels = ['none', 'stated', 'vouched', 'claimed', 'approved'];
    const p = mapBrokerError(403, { error: 'principal_insufficient', message: 'm', required_principal_level: 'claimed', principal_level: 'none', principal_levels: levels, claim: CLAIM }) as ForbiddenError;
    expect(p).toMatchObject({ code: 'principal_insufficient', principal: { required: 'claimed', actual: 'none', levels }, claim: { code: CLAIM.code } });
    expect(p.accountable).toBeUndefined();

    const a = mapBrokerError(403, { error: 'accountable_insufficient', message: 'm', required_accountable_level: 'verified', accountable_level: 'domain_verified', accountable_levels: ['none', 'verified'], ...raw.targetRoles }) as ForbiddenError;
    expect(a.accountable).toEqual({ ...expected.targetRoles, required: 'verified', levels: ['none', 'verified'] });

    const d = mapBrokerError(403, { error: 'deployer_not_allowed', message: 'm', allowed_deployers: ['prf_org_other'], ...raw.targetRoles }) as ForbiddenError;
    expect(d.accountable).toEqual({ ...expected.targetRoles, allowedDeployers: ['prf_org_other'] });
    expect((mapBrokerError(403, { error: 'forbidden', message: 'm' }) as ForbiddenError).accountable).toBeUndefined();
  });

  describe('the request authorization flow (broker SPEC-005 part 7)', () => {
    const LINK = { status: 'pending', url: 'https://platform.parafe.ai/authorize?code=K7QX-M2PD-9T', code: 'K7QX-M2PD-9T', expires_at: '2026-12-31T23:00:00.000Z' };
    const refusal = (request_authorization?: unknown) => mapBrokerError(403, {
      error: 'principal_insufficient', message: 'm', required_principal_level: 'authorized_passkey', principal_level: 'claimed',
      principal_levels: ['none', 'claimed', 'authorized_passkey'], request_authorization, hint: 'h',
    }) as ForbiddenError;

    it('a refusal carries the link for the person, or that they declined', () => {
      expect(refusal(LINK)).toMatchObject({
        principal: { required: 'authorized_passkey', actual: 'claimed' }, hint: 'h',
        requestAuthorization: { status: 'pending', url: LINK.url, code: LINK.code, expiresAt: LINK.expires_at },
      });
      expect(refusal({ status: 'declined' }).requestAuthorization).toEqual({ status: 'declined' });
      for (const none of [undefined, null, 'x', { status: 'pending' }, { status: 'pending', url: 5, code: 'c' }, { status: 'later', url: 'u', code: 'c' }]) {
        expect(refusal(none).requestAuthorization).toBeUndefined();
      }
    });

    it('getRequestAuthorization() reads where it stands, without credentials', async () => {
      respond = () => ({ status: 200, body: {
        code: LINK.code, status: 'authorized', expires_at: LINK.expires_at, use_before: '2026-12-31T21:05:00.000Z',
        organization: { name: 'SoHo Donuts', domain: 'sohodonuts.example', verified: true }, request: { scope: 'order', name: 'Place an order' },
        agent: { agent_id: 'prf_agent_a', name: 'alex-assistant' }, accepts: ['passkey'],
      } });
      const status = await new ParafeClient({ brokerUrl: 'https://broker.test', apiKey: 'prf_key_live_test', retries: 0 }).getRequestAuthorization('../agents?x');
      expect(calls[0]).toMatchObject({ url: 'https://broker.test/request-authorization/..%2Fagents%3Fx' });
      expect(calls[0].headers ?? {}).not.toHaveProperty('Authorization');
      expect(status).toEqual({
        code: LINK.code, status: 'authorized', expiresAt: LINK.expires_at, useBefore: '2026-12-31T21:05:00.000Z',
        organization: { name: 'SoHo Donuts', domain: 'sohodonuts.example', verified: true }, request: { scope: 'order', name: 'Place an order' },
        agent: { agentId: 'prf_agent_a', name: 'alex-assistant' }, accepts: ['passkey'],
      });
    });

    it('a consent token and a receipt say how and when the person authorized the request', async () => {
      const client = await clientWithCredentials();
      const principal = { type: 'personal', level: 'authorized_2fa', method: 'claim', authorized_at: '2026-12-31T21:00:00.000Z' };
      expect((await client.verifyConsentLocally(await token({ initiator_principal: principal }), jwks)).initiatorPrincipal)
        .toEqual({ type: 'personal', level: 'authorized_2fa', method: 'claim', authorizedAt: '2026-12-31T21:00:00.000Z' });
      expect(await client.verifyConsentLocally(await token({ initiator_principal: { ...principal, authorized_at: 5 } }), jwks)).not.toHaveProperty('initiatorPrincipal');

      const receipt = await new jose.SignJWT({ participants: {}, consent_tokens: [{ scope: 's', initiator_principal_level: 'authorized_2fa', authorized_at: principal.authorized_at }, { scope: 't' }] })
        .setProtectedHeader({ alg: 'ES256' }).sign(broker.privateKey);
      expect(decodeReceipt(receipt).consentTokens).toMatchObject([
        { initiatorPrincipalLevel: 'authorized_2fa', authorizedAt: principal.authorized_at },
        { initiatorPrincipalLevel: null, authorizedAt: null },
      ]);
    });
  });
});
