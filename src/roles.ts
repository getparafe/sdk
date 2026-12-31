/**
 * Broker SPEC-005: the principal of a session and an agent's provider, deployer
 * and accountable party, as the broker sends them (snake_case), in this SDK's
 * camelCase. Fields this version doesn't know pass through. A malformed value
 * reads as absent, and one malformed role makes the whole roles object absent:
 * a bad provider must not look like "no provider".
 */
import type { AccountableParty, AgentDeployer, AgentProvider, AgentRoles, SessionPrincipal } from './types.js';

type Raw = Record<string, unknown>;
const isObject = (v: unknown): v is Raw => typeof v === 'object' && v !== null && !Array.isArray(v);
const camel = (o: Raw): Raw =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase()), v]));

const TEXT = ['id', 'domain', 'ref', 'name', 'origin', 'org_id', 'tier', 'level', 'status', 'source', 'authorized_at'];

/** A party with the string fields a caller relies on; undefined when it isn't one. */
function party<T>(raw: unknown, required: string[]): T | undefined {
  if (!isObject(raw) || !required.every((k) => typeof raw[k] === 'string')) return undefined;
  if (TEXT.some((k) => raw[k] !== undefined && raw[k] !== null && typeof raw[k] !== 'string')) return undefined;
  return camel(raw) as T;
}

export function sessionPrincipal(raw: unknown): SessionPrincipal | undefined {
  if (isObject(raw) && raw.vouched_by != null && !party(raw.vouched_by, ['type'])) return undefined;
  return party<SessionPrincipal>(raw, ['level']);
}

export function agentRoles(raw: unknown): AgentRoles | undefined {
  if (!isObject(raw)) return undefined;
  const accountableParty = party<AccountableParty>(raw.accountable_party, ['level']);
  const provider = raw.provider == null ? null : party<AgentProvider>(raw.provider, ['level', 'status']);
  const deployer = raw.deployer == null ? null : party<AgentDeployer>(raw.deployer, ['id']);
  if (!accountableParty || provider === undefined || deployer === undefined) return undefined;
  return { provider, deployer, accountableParty };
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
