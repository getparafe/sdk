/**
 * Broker SPEC-005: the principal of a session and an agent's provider, deployer
 * and accountable party, as the broker sends them (snake_case), in this SDK's
 * camelCase. Fields this version doesn't know pass through. Something that isn't
 * the expected shape reads as absent, so a check on it fails.
 */
import type { AccountableParty, AgentDeployer, AgentProvider, AgentRoles, SessionPrincipal } from './types.js';

type Raw = Record<string, unknown>;
const isObject = (v: unknown): v is Raw => typeof v === 'object' && v !== null && !Array.isArray(v);
const camel = (o: Raw): Raw =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase()), v]));

/** A party with the string fields a caller relies on; null when it isn't one. */
function party<T>(raw: unknown, required: string[]): T | null {
  return isObject(raw) && required.every((k) => typeof raw[k] === 'string') ? (camel(raw) as T) : null;
}

export function sessionPrincipal(raw: unknown): SessionPrincipal | undefined {
  return party<SessionPrincipal>(raw, ['level']) ?? undefined;
}

export function agentRoles(raw: unknown): AgentRoles | undefined {
  if (!isObject(raw)) return undefined;
  const accountableParty = party<AccountableParty>(raw.accountable_party, ['level']);
  if (!accountableParty) return undefined;
  return {
    provider: party<AgentProvider>(raw.provider, ['level', 'status']),
    deployer: party<AgentDeployer>(raw.deployer, ['id']),
    accountableParty,
  };
}

/** Both sides' principal and roles from a consent token's claims, leaving out what isn't there. */
export function responsibleParties(claims: Raw): {
  initiatorPrincipal?: SessionPrincipal;
  targetPrincipal?: SessionPrincipal;
  initiatorRoles?: AgentRoles;
  targetRoles?: AgentRoles;
} {
  const all = {
    initiatorPrincipal: sessionPrincipal(claims.initiator_principal),
    targetPrincipal: sessionPrincipal(claims.target_principal),
    initiatorRoles: agentRoles(claims.initiator_roles),
    targetRoles: agentRoles(claims.target_roles),
  };
  return Object.fromEntries(Object.entries(all).filter(([, v]) => v !== undefined));
}
