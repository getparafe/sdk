/**
 * Typed error classes for @getparafe/sdk
 * Each error maps to the broker's documented error codes.
 */

import { agentRoles } from './roles.js';
import type { AccountableLevel, AgentRoles, PrincipalLevel, RequestAuthorization } from './types.js';

export class ParafeError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  constructor(message: string, code: string, statusCode: number) {
    super(message);
    this.name = 'ParafeError';
    this.code = code;
    this.statusCode = statusCode;
    // Maintain proper prototype chain for instanceof checks
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class ValidationError extends ParafeError {
  /** Each problem the broker found (e.g. registration fields), when it lists them. */
  public readonly details?: string[];
  /** Scope policy fields the broker doesn't know. */
  public readonly unknownFields?: string[];

  constructor(message: string, code = 'validation_error', extra: { details?: string[]; unknownFields?: string[] } = {}) {
    super(message, code, 400);
    this.name = 'ValidationError';
    if (extra.details) this.details = extra.details;
    if (extra.unknownFields) this.unknownFields = extra.unknownFields;
  }
}

export class AuthError extends ParafeError {
  constructor(message: string, code = 'unauthorized') {
    super(message, code, 401);
    this.name = 'AuthError';
  }
}

export class ForbiddenError extends ParafeError {
  /**
   * Phase 1.5: on a handshake refused for identity or tier (identity_insufficient,
   * tier_insufficient) when no person has claimed the agent yet, a claim link to show the
   * person it acts for, and a hint saying so.
   */
  public readonly claim?: { url: string; code: string; expiresAt: string };
  public readonly hint?: string;
  /**
   * B18: on a handshake refused by a reputation floor (tenure_insufficient,
   * completion_rate_insufficient, denied_requests_exceeded,
   * counterparties_insufficient, handshake_success_rate_insufficient), which
   * signal fell short, what the policy requires and what the agent has.
   */
  public readonly reputation?: { signal: string; required: number; actual: number };
  /**
   * Broker SPEC-005: on `principal_insufficient`, how strongly the scope requires it to be
   * proven who your agent acts for, and what this session has. `levels`: weakest first.
   */
  public readonly principal?: { required: PrincipalLevel; actual: PrincipalLevel; levels: string[] };
  /**
   * On `principal_insufficient`, when the person responsible for your agent has to authorize
   * this request on Parafé's page (the request authorization flow): the link to show them,
   * or that they declined.
   */
  public readonly requestAuthorization?: RequestAuthorization;
  /**
   * Broker SPEC-005: on a refusal about who is responsible for your agent
   * (`accountable_insufficient`, `deployer_required`, `deployer_not_allowed`,
   * `provider_not_allowed`): who the broker knows to be, and what the scope requires.
   */
  public readonly accountable?: AccountableRefusal;

  constructor(
    message: string,
    code = 'forbidden',
    extra: {
      claim?: { url: string; code: string; expiresAt: string };
      hint?: string;
      reputation?: { signal: string; required: number; actual: number };
      principal?: { required: PrincipalLevel; actual: PrincipalLevel; levels: string[] };
      requestAuthorization?: RequestAuthorization;
      accountable?: AccountableRefusal;
    } = {}
  ) {
    super(message, code, 403);
    this.name = 'ForbiddenError';
    if (extra.claim) this.claim = extra.claim;
    if (extra.hint) this.hint = extra.hint;
    if (extra.reputation) this.reputation = extra.reputation;
    if (extra.principal) this.principal = extra.principal;
    if (extra.requestAuthorization) this.requestAuthorization = extra.requestAuthorization;
    if (extra.accountable) this.accountable = extra.accountable;
  }
}

/** Who the broker knows to be responsible for the refused agent, and what the scope requires. */
export interface AccountableRefusal extends AgentRoles {
  /** `accountable_insufficient`: the level required (`accountableParty.level` is the agent's), and every level, weakest first. */
  required?: AccountableLevel;
  levels?: string[];
  /** The scope accepts only these. */
  allowedProviders?: string[];
  allowedDeployers?: string[];
}

export class NotFoundError extends ParafeError {
  constructor(message: string, code = 'not_found') {
    super(message, code, 404);
    this.name = 'NotFoundError';
  }
}

export class ConflictError extends ParafeError {
  /** The broker's response body (e.g. a duplicate action receipt's original acknowledgment). */
  public readonly body?: Record<string, unknown>;

  constructor(message: string, code = 'conflict', body?: Record<string, unknown>) {
    super(message, code, 409);
    this.name = 'ConflictError';
    if (body) this.body = body;
  }
}

export class ExpiredError extends ParafeError {
  constructor(message: string, code = 'expired') {
    super(message, code, 410);
    this.name = 'ExpiredError';
  }
}

export class RateLimitError extends ParafeError {
  constructor(message: string, code = 'rate_limit_exceeded') {
    super(message, code, 429);
    this.name = 'RateLimitError';
  }
}

export class InternalError extends ParafeError {
  constructor(message: string, code = 'internal_error') {
    super(message, code, 500);
    this.name = 'InternalError';
  }
}

export class NetworkError extends ParafeError {
  constructor(message: string, code = 'network_error') {
    super(message, code, 0);
    this.name = 'NetworkError';
  }
}

/** A refusal's `request_authorization`; undefined when there is none, or none this version can read. */
function requestAuthorization(raw: unknown): RequestAuthorization | undefined {
  const r = (raw ?? {}) as { status?: unknown; url?: unknown; code?: unknown; expires_at?: unknown };
  if (r.status === 'declined') return { status: 'declined' };
  return r.status === 'pending' && typeof r.url === 'string' && typeof r.code === 'string'
    ? { status: 'pending', url: r.url, code: r.code, expiresAt: String(r.expires_at) }
    : undefined;
}

/**
 * Map a broker HTTP response to the appropriate typed error.
 */
export function mapBrokerError(statusCode: number, body: Record<string, unknown>): ParafeError {
  const code = (body.error as string) || 'unknown_error';
  const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : undefined);
  const details = strings(body.details);
  const message = (body.message as string) || (body.reason as string) || details?.join('; ') || (body.error as string) || 'Unknown error';

  switch (statusCode) {
    case 400:
      return new ValidationError(message, code, { details, unknownFields: strings(body.unknown_fields) });
    case 401:
      return new AuthError(message, code);
    case 403: {
      const roles = agentRoles(body);
      const required = typeof body.required_accountable_level === 'string' ? body.required_accountable_level : undefined;
      const [levels, allowedProviders, allowedDeployers] = [strings(body.accountable_levels), strings(body.allowed_providers), strings(body.allowed_deployers)];
      const claim = body.claim as { claim_url?: string; code?: string; expires_at?: string } | undefined;
      return new ForbiddenError(message, code, {
        claim: claim && typeof claim.claim_url === 'string' && typeof claim.code === 'string'
          ? { url: claim.claim_url, code: claim.code, expiresAt: String(claim.expires_at) }
          : undefined,
        hint: typeof body.hint === 'string' ? body.hint : undefined,
        reputation: typeof body.signal === 'string' && typeof body.required === 'number' && typeof body.actual === 'number'
          ? { signal: body.signal, required: body.required, actual: body.actual }
          : undefined,
        principal: typeof body.required_principal_level === 'string' && typeof body.principal_level === 'string'
          ? { required: body.required_principal_level, actual: body.principal_level, levels: strings(body.principal_levels) ?? [] }
          : undefined,
        requestAuthorization: requestAuthorization(body.request_authorization),
        accountable: roles && {
          ...roles,
          ...(required && { required }),
          ...(levels && { levels }),
          ...(allowedProviders && { allowedProviders }),
          ...(allowedDeployers && { allowedDeployers }),
        },
      });
    }
    case 404:
      return new NotFoundError(message, code);
    case 409:
      return new ConflictError(message, code, body);
    case 410:
      return new ExpiredError(message, code);
    case 429:
      return new RateLimitError(message, code);
    case 500:
    default:
      return new InternalError(message, code);
  }
}
