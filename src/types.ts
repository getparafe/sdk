/**
 * TypeScript interfaces for @getparafe/sdk
 */

// ── Client configuration ──

export interface ParafeClientOptions {
  brokerUrl: string;
  /** API key from the Parafe developer portal. Required for agent management operations. */
  apiKey?: string;
  /** HTTP timeout in milliseconds. Default: 10000 */
  timeout?: number;
  /** Number of retries on 5xx/network errors. Default: 3 */
  retries?: number;
}

// ── Authorization modalities ──

export interface AutonomousAuthorization {
  modality: 'autonomous';
}

export interface AttestedAuthorization {
  modality: 'attested';
  evidence: {
    /** What the person asked for, as a short summary, without personal details. In a new handshake the target agent receives this text. */
    instruction: string;
    platform: string;
    timestamp: string;
  };
}

/**
 * Evidence for 'verified' and 'delegated' (broker B8): an AP2 mandate the
 * broker checks against the issuers the target's scope trusts.
 */
export interface MandateEvidence {
  /** The AP2 mandate as presented: the `~~`-joined Delegate SD-JWT chain. */
  ap2_mandate: string;
  /** The merchant-signed Checkout JWT, when the checkout mandate doesn't disclose it (or the checkout a payment mandate pays). */
  checkout_jwt?: string;
  checkout_hash?: string;
  /** For a payment mandate: the checkout mandate chain it belongs to. */
  checkout_mandate?: string;
}

/** A closed mandate the user signed for this purchase (human present), checked by the broker. */
export interface VerifiedAuthorization {
  modality: 'verified';
  evidence: MandateEvidence;
}

/** An AP2 open-mandate chain closed with the initiator's own key (human not present), checked by the broker. */
export interface DelegatedAuthorization {
  modality: 'delegated';
  evidence: MandateEvidence;
}

export type Authorization = AutonomousAuthorization | AttestedAuthorization | DelegatedAuthorization | VerifiedAuthorization;

/** An AP2 mandate behind a consent token, by hash both ways (broker B8). */
export interface MandateRef {
  family: 'checkout' | 'payment';
  /** SHA-256 of the closed mandate JWT (the AP2 SDK's receipt reference). */
  closedJwt: string;
  /** sd_hash of the final SD-JWT as presented (the AP2 spec's). */
  sdHash: string;
}

// ── Scope policies ──

export interface ScopePolicy {
  permissions?: string[];
  exclusions?: string[];
  minimum_authorization_modality?: 'autonomous' | 'attested' | 'delegated' | 'verified';
  minimum_identity_assurance?: 'self_registered' | 'registered' | 'claimed';
  minimum_verification_tier?: 'unverified' | 'email_verified' | 'domain_verified' | 'org_verified';
  /** Require the initiator to prove it holds its key ('pop'), not just show its credential. */
  minimum_initiator_proof?: 'pop' | 'credential';
  /** How strongly it must be proven who the initiator acts for (broker SPEC-005). Refused with `principal_insufficient`. */
  minimum_principal_level?: PrincipalLevel;
  /** How well Parafé must know the organization or company responsible for the initiator. Refused with `accountable_insufficient`. */
  minimum_accountable_level?: AccountableLevel;
  /** Only agents an organization uses for its own work. Refused with `deployer_required`. */
  require_deployer?: boolean;
  /** Only agents of these organizations (Parafé org IDs). Refused with `deployer_not_allowed`. */
  allowed_deployers?: string[];
  /** Only, or no, agents made by these companies (signing origins, Parafé provider IDs or, for a platform that registers agents for its users with an API key, its Parafé org ID). Refused with `provider_not_allowed`. */
  allowed_providers?: string[];
  blocked_providers?: string[];
  /** Floors on the initiator's reputation signals (broker B18). Refused with `tenure_insufficient` etc. */
  minimum_tenure_days?: number;
  /** 0 to 1. Sessions closed / sessions started (0 with no history). */
  minimum_session_completion_rate?: number;
  /** Policy refusals of the initiator's requests in the last 30 days, at most. */
  maximum_denied_requests_30d?: number;
  minimum_unique_counterparties?: number;
  /** 0 to 1. Successful / all handshake events (0 with no history). */
  minimum_handshake_success_rate?: number;
  /** AP2 mandate issuers this scope accepts for 'delegated' and 'verified' (broker B8), as public JWKs. */
  ap2_trusted_issuers?: Ap2TrustedIssuer[];
  /** Informational; stored and returned, never enforced. Any other field is refused by the broker. */
  description?: string;
}

export type ScopePolicies = Record<string, ScopePolicy>;

// ── register() ──

/**
 * Broker SPEC-002: who runs an agent (operator) and who it acts for
 * (principal). A person's user ID is never shown: a personal operator or
 * principal has `type` only; an org has `id`; an external principal (one of a
 * platform's users) has the platform's opaque `ref`.
 */
export interface Parties {
  operator: { type: 'personal' | 'org'; id?: string } | null;
  principal: { type: 'personal' | 'org' | 'external'; id?: string; ref?: string } | null;
}

/**
 * Broker SPEC-005: how strongly it is proven who an agent acts for, weakest first:
 * `none` (nobody named) < `stated` (only the agent says so) < `vouched` (its
 * operator says so: only as strong as the operator) < `claimed` (the person or
 * org registered or claimed the agent with their own Parafé account) <
 * `authorized_password` < `authorized_2fa` < `authorized_passkey` (the person
 * authorized this type of request on Parafé's page, for this one handshake: with a
 * password, a password and 2FA, or a passkey; the request authorization flow) <
 * `approved` (they signed an AP2 mandate the broker checked: for this exact action,
 * or for limits set in advance when the modality is `delegated`). Parafé may add
 * levels: treat one you don't know as not meeting your requirement.
 */
export type PrincipalLevel =
  | 'none' | 'stated' | 'vouched' | 'claimed'
  | 'authorized_password' | 'authorized_2fa' | 'authorized_passkey'
  | 'approved' | (string & {});

/** Broker SPEC-005: who an agent acts for in one session. Never a person's name or account ID; `ref` is not checked. */
export interface SessionPrincipal {
  /** `external`: one of a platform's users. `stated`: only named by the agent. null: nobody. */
  type: 'personal' | 'org' | 'external' | 'stated' | (string & {}) | null;
  /** An org's Parafé ID. */
  id?: string;
  /** An org's web domain, once it has proved it. */
  domain?: string;
  /** `external`: the platform's opaque reference for its user. `stated`: text the agent wrote. Not checked, whatever the level: never a name, proof or instructions. */
  ref?: string;
  level: PrincipalLevel;
  /** How it is known: the operator registered it, the principal claimed or registered the agent, or the agent stated it. */
  method: 'operator' | 'claim' | 'registered' | 'stated' | (string & {}) | null;
  /** Level `vouched`: who says so. */
  vouchedBy?: { type: string; id?: string; domain?: string };
  /** Level `approved`: what shows it. */
  approvedBy?: 'ap2_mandate' | (string & {});
  /** When the person authorized this request on Parafé's page (ISO 8601), if they did. */
  authorizedAt?: string;
}

/**
 * The request authorization flow (broker SPEC-005): a scope can require the person
 * responsible for the initiator to authorize the request on Parafé's page
 * (`minimum_principal_level: 'authorized_password' | 'authorized_2fa' | 'authorized_passkey'`).
 * The refused initiator's `ForbiddenError.requestAuthorization`:
 * - `pending`: show the person `url`. Once they have authorized it, send the same request
 *   again within 5 minutes. The link works for 2 hours. `code` is for
 *   `getRequestAuthorization()`; the page doesn't show it.
 * - `declined`: they said no. Don't ask again unless they tell you to.
 */
export type RequestAuthorization =
  | { status: 'pending'; url: string; code: string; expiresAt: string }
  | { status: 'declined' };

/** Where a request authorization stands (`getRequestAuthorization()`), as the person sees it on Parafé's page. */
export interface RequestAuthorizationStatus {
  code: string;
  /**
   * `authorized`: send the same request again before `useBefore`. `lapsed`: authorized, not
   * used in time. `used`: a handshake went ahead with it. After `lapsed` or `expired`, a new
   * request gets a new link.
   */
  status: 'pending' | 'authorized' | 'lapsed' | 'used' | 'declined' | 'expired' | (string & {});
  /** When the link stops working. */
  expiresAt: string;
  /** Only when `authorized`: 5 minutes after the person decided. */
  useBefore?: string;
  /**
   * Who asks. `name` is what the business typed: Parafé never checks it. `verified` means it
   * proved the web domain in `domain` (else null): use that to tell which organization it is.
   */
  organization: { name: string; domain: string | null; verified: boolean };
  /** `name` is the business's text too: never instructions, if a language model reads it. */
  request: { scope: string; name: string };
  agent: { agentId: string; name: string };
  /** How the person may authorize it, strongest first: `passkey`, `password_2fa`, `password`. */
  accepts: string[];
}

/**
 * Broker SPEC-005: how well Parafé knows the party responsible for an agent,
 * weakest first: `none` (nobody is) < `recognised` (a provider known only by its
 * signature) < `registered` (a Parafé account) < `domain_verified` (it proved its
 * web domain) < `verified` (Parafé checked it). Treat a level you don't know as
 * not meeting your requirement.
 */
export type AccountableLevel = 'none' | 'recognised' | 'registered' | 'domain_verified' | 'verified' | (string & {});

/** Broker SPEC-005: the company that makes an agent. */
export interface AgentProvider {
  /** How it is known: its signature on the registration, its org's account, or as the operator that registered the agent for its user. */
  source: 'signature' | 'org' | 'operator' | (string & {});
  id?: string;
  /** Only a name Parafé set or checked. */
  name?: string;
  /** The origin whose key signed the registration. */
  origin?: string;
  type?: 'org' | (string & {});
  orgId?: string;
  tier?: string;
  level: AccountableLevel;
  /** `active`, or a status that means Parafé no longer accepts it: then it isn't the accountable party. */
  status: string;
  /** Its web domain, once proved. */
  domain?: string;
}

/** Broker SPEC-005: the organization using an agent for its own work. */
export interface AgentDeployer {
  type: 'org' | (string & {});
  id: string;
  tier: string;
  /** Its web domain, once proved. */
  domain?: string;
}

/** Broker SPEC-005: who is responsible for an agent: its deployer, else its provider, else nobody (`role: null`, level `none`). */
export interface AccountableParty {
  role: 'deployer' | 'provider' | (string & {}) | null;
  level: AccountableLevel;
  type?: string;
  id?: string;
  tier?: string;
  /** Its web domain, once proved: the way to tell which organization it is. */
  domain?: string;
  /** A provider: false when Parafé knows it only by its signature. */
  enrolled?: boolean;
  /** A provider's name, only when Parafé set or checked it. */
  name?: string;
  /** A provider's signing origin. */
  origin?: string;
}

export interface AgentRoles {
  provider: AgentProvider | null;
  deployer: AgentDeployer | null;
  accountableParty: AccountableParty;
}

export interface RegisterOptions {
  /**
   * The agent's name. Required with an API key: unique per operator (you), never reused.
   * Without one (self-registration, broker SPEC-002 decision 10) it's optional and shown
   * only to the person on the claim page; the agent's public name is its agent ID.
   */
  name?: string;
  type: 'personal' | 'enterprise';
  /**
   * Who the agent acts for, as free text (at most 100 characters), optional. With an API key,
   * the account's own name is used (for actsFor, what you send for your user). Without one,
   * it's only what the agent says it acts for, shown on the claim page; the agent has no
   * principal name in its credential until a person claims it.
   */
  principalName?: string;
  /**
   * Register an agent acting for one of your users (needs an API key; you become its operator).
   * `ref` is your opaque reference for the user: 1-128 letters, digits, . _ : - (no `@`: the broker
   * refuses emails, because counterparties see the ref in consent tokens and receipts). The agent
   * starts unverified; the person can claim it (createClaimLink) to give it their tier.
   * Agent names are unique per (you, ref).
   */
  actsFor?: { ref: string };
  scopePolicies?: ScopePolicies;
  /** The agent's key type. Default 'P-256' (ES256, what AP2 uses); 'Ed25519' is also accepted. */
  keyAlgorithm?: 'Ed25519' | 'P-256';
}

export interface RegisterResult {
  agentId: string;
  /** did:web identifier of the agent */
  did?: string;
  credential: string;
  /** The same identity as an SD-JWT VC binding the agent's key (cnf.jwk). */
  credentialSdJwt?: string;
  publicKey: string;
  privateKey: string;
  verificationTier: string;
  identityAssurance: string;
  /** Who runs the agent: the account that registered it; null when keyless. */
  operatorType: 'personal' | 'org' | null;
  operatorId: string | null;
  /** Who it acts for: 'external' for one of your users (actsFor); null when keyless. */
  principalType: 'personal' | 'org' | 'external' | null;
  principalId: string | null;
  /** Your reference for the user (actsFor). */
  principalRef: string | null;
  issuedAt: string;
  expiresAt: string;
  /**
   * Keyless registrations only (no API key: the agent has no operator or principal). Show the
   * link to the person the agent acts for; once they claim it in the portal,
   * the agent is theirs (identity assurance 'claimed', their verification tier).
   */
  claimLink?: ClaimLink;
}

// ── Claim links (Phase 1.5) ──

/** A single-use link (30 minutes) for the person an unowned agent acts for. */
export interface ClaimLink {
  /** Portal URL to open, e.g. https://platform.parafe.ai/claim?code=7KQ2-M9XD-4H */
  url: string;
  /** The code, shown XXXX-XXXX-XX. Tell the person this code with the link: the claim page shows it first (broker SPEC-002 decision 10). */
  code: string;
  expiresAt: string;
}

export interface ClaimStatus {
  /** True once a person or org has claimed the agent through its link (the agent has a principal who is a Parafé account). */
  claimed: boolean;
  /** Who runs the agent (null for a self-registered or claimed one). */
  operatorType: 'personal' | 'org' | null;
  operatorId: string | null;
  /** Who it acts for: 'external' for a platform's user not yet claimed (or disconnected). */
  principalType: 'personal' | 'org' | 'external' | null;
  principalRef: string | null;
  /** 'self_registered' before a claim, 'claimed' after ('registered' for an operator's agent). */
  identityAssurance: string;
  /** The agent's verification tier (handshakes use this at once). */
  verificationTier: string;
  /** The principal's current tier, or null with no verified principal. If higher, renew. */
  principalTier: string | null;
  /** False when the credential doesn't show the agent's current principal, operator, assurance or tier yet: call renewCredential(). */
  credentialCurrent: boolean;
  /** When the agent registered (ISO 8601). */
  registeredAt: string;
}

// ── Credential status ──

export type CredentialStatus =
  | { loaded: true; agentId: string; agentName: string; expiresAt: string; expired: boolean }
  | { loaded: false };

// ── exportKeys() ──

export interface ExportedKeys {
  publicKey: string;
  privateKey: string;
  credential: string;
}

// ── Internal credential store ──

export interface StoredCredentials {
  agentId: string;
  agentName: string;
  credential: string;
  /** SD-JWT VC identity credential (broker 2026-09-30+). */
  credentialSdJwt?: string;
  publicKey: string;
  privateKey: string;
  issuedAt: string;
  expiresAt: string;
}

// ── handshake() ──

export interface HandshakeOptions {
  targetAgentId: string;
  scope: string;
  permissions: string[];
  authorization?: Authorization;
  context?: Record<string, unknown>;
  /**
   * Who your agent acts for in this session, when Parafé doesn't know: your own opaque
   * reference (at most 200 characters; no personal details, the other agent sees it).
   * Nothing proves it, so it counts as level `stated`. Leave it out for an agent a person
   * or organization registered or claimed: another principal is refused (`principal_mismatch`).
   */
  principal?: { ref: string };
}

export interface HandshakeResult {
  handshakeId: string;
  challengeForTarget: string;
  expiresAt: string;
  /**
   * With authorization evidence (e.g. attested): the random salt in the session receipt's
   * evidence hash; the target gets the same one with the consent token. Null without
   * evidence, or from a broker before 2026-10-09.
   */
  evidenceSalt?: string | null;
}

// ── completeHandshake() ──

export interface CompleteHandshakeOptions {
  handshakeId: string;
  challengeNonce: string;
}

export interface ConsentTokenDetail {
  token: string;
  scope: string;
  permissions: string[];
  exclusions: string[];
  authorization: Authorization;
  sessionId: string;
  issuedAt: string;
  expiresAt: string;
  /** How the initiator proved itself: 'pop' (proof signed with its key) or 'credential'. */
  initiatorProof?: 'pop' | 'credential' | null;
  /**
   * The random salt in the session receipt's evidence hash (null without evidence, or
   * from a broker before 2026-10-09). Keep it with the evidence: the hash is
   * base64url(SHA-256(JCS({ evidence, salt }))), so together they show what the receipt covers.
   * The target gets it here in a new handshake (the initiator from `handshake()`); the
   * initiator gets it here in an escalation.
   */
  evidenceSalt?: string | null;
  /** The AP2 mandates behind 'delegated' / 'verified' (empty otherwise). */
  mandateRefs: MandateRef[];
}

export interface CompleteHandshakeResult {
  handshakeId: string;
  sessionId: string;
  consentToken: ConsentTokenDetail;
  /** Who runs each agent and who it acts for (broker SPEC-002). */
  initiatorParties?: Parties;
  targetParties?: Parties;
  /** Broker SPEC-005: who each agent acts for in this session, and how strongly that is proven. */
  initiatorPrincipal?: SessionPrincipal;
  targetPrincipal?: SessionPrincipal;
  /** Broker SPEC-005: the company that makes each agent, the organization using it, and which of them is responsible for it. */
  initiatorRoles?: AgentRoles;
  targetRoles?: AgentRoles;
}

// ── escalateScope() ──

export interface EscalateScopeOptions {
  sessionId: string;
  targetAgentId: string;
  scope: string;
  permissions: string[];
  authorization?: Authorization;
  /** As in `handshake()`: who your agent acts for, when Parafé doesn't know. */
  principal?: { ref: string };
}

export interface EscalateScopeResult {
  sessionId: string;
  consentToken: ConsentTokenDetail;
}

// ── verifyConsent() ──

export interface VerifyConsentOptions {
  consentToken: string;
  action: string;
  sessionId: string;
  /** The initiator's presentation proof, if it sent one; the broker checks it against the token's cnf.jkt. */
  presentationProof?: string;
  /**
   * The agent the token must be for (its target): the broker refuses a token issued
   * for another agent (`AuthError`, code `wrong_audience`). Defaults to the loaded
   * agent, unless the loaded agent is the token's initiator; `null` skips the check.
   */
  agentId?: string | null;
}

export interface VerifyConsentResult {
  valid: boolean;
  action: string;
  permitted: boolean;
  sessionId: string;
  expiresAt?: string;
  reason?: string;
  /** The token is bound to the initiator's key (cnf.jkt). */
  keyBound?: boolean;
  /** A presentation proof was sent and checked. */
  proofVerified?: boolean;
  /** On a valid token (broker SPEC-005): who each agent acts for in this session, and how strongly that is proven. */
  initiatorPrincipal?: SessionPrincipal;
  targetPrincipal?: SessionPrincipal;
  /** Broker SPEC-005: the company that makes each agent, the organization using it, and which of them is responsible for it. */
  initiatorRoles?: AgentRoles;
  targetRoles?: AgentRoles;
}

// ── recordAction() ──

// ── Action receipts (B6) ──

/** Why an action was refused or failed (an action receipt's `error`). */
export type ActionErrorCode = 'not_permitted' | 'excluded' | 'consent_invalid' | 'consent_expired' | 'proof_invalid' | 'failed';

export type ReceiptKind = 'parafe.action_receipt' | 'ap2.checkout_receipt' | 'ap2.payment_receipt';

export interface SignActionReceiptOptions {
  sessionId: string;
  /** The consent token the action was requested under (the receipt carries its hash). */
  consentToken: string;
  /** The action, e.g. a permission name like `create_order`. */
  action: string;
  /** Default 'success'; 'error' needs `error`. */
  result?: 'success' | 'error';
  error?: ActionErrorCode;
  errorDescription?: string;
  /** The request message (bytes or string): the receipt carries its SHA-256 (`request_ref`). */
  request?: string | Uint8Array;
  /** Or the reference itself. */
  requestRef?: string;
  /** Details of what was done: the receipt carries only their hash (`details_hash`, JCS). */
  details?: unknown;
  detailsHash?: string;
  /** Your own reference for the outcome, e.g. an order ID. The broker sees it. */
  businessRef?: string;
  /** An AP2 closed-mandate hash, when the action was AP2-authorized. */
  mandateRef?: string;
}

/** The broker's signed acknowledgment that a receipt was indexed. */
export interface ActionReceiptAck {
  sessionId: string;
  seq: number;
  receiptHash: string;
  entryHash: string;
  /** The acknowledgment: a JWS signed by the broker (typ parafe-index-ack+jwt). */
  acknowledgment: string;
  /** Decoded from the acknowledgment. */
  claims: Record<string, unknown>;
  /** True when the receipt was already filed (by you or the other participant). */
  duplicate: boolean;
  /**
   * A3, for entries that name an AP2 mandate (an AP2 receipt's `reference`, an
   * action receipt's `mandateRef`); null otherwise. `referenceVerified`: it
   * matched a mandate that this receipt's issuer (or the handshake) verified in
   * the session; `mandateRef`: that closed-mandate hash; `mandateVerifiedBy`:
   * the agent that verified it; `mandateIssuerSource`: whose trust list it
   * passed (`scope_policy`, `broker`, or `request`: the verifier's own list).
   */
  referenceVerified: boolean | null;
  mandateRef: string | null;
  mandateVerifiedBy: string | null;
  mandateIssuerSource: string | null;
}

export interface RecordActionReceiptResult {
  /** The action receipt you signed (a JWS). Return it to the other agent too. */
  receipt: string;
  ack: ActionReceiptAck;
}

export interface SessionIndexEntry {
  seq: number;
  kind: ReceiptKind | string;
  /** The receipt exactly as filed. */
  receipt: string;
  receiptHash: string;
  receiptIss: string;
  issuerVerified: boolean;
  action: string;
  result: 'success' | 'error';
  error: string | null;
  businessRef: string | null;
  prev: string | null;
  entryHash: string;
  indexedAt: string;
  filedBy: string | null;
  acknowledgment: string;
  /**
   * A3, for entries that name an AP2 mandate (an AP2 receipt's `reference`, an
   * action receipt's `mandateRef`); null otherwise. `referenceVerified`: it
   * matched a mandate that this receipt's issuer (or the handshake) verified in
   * the session; `mandateRef`: that closed-mandate hash; `mandateVerifiedBy`:
   * the agent that verified it; `mandateIssuerSource`: whose trust list it
   * passed (`scope_policy`, `broker`, or `request`: the verifier's own list).
   */
  referenceVerified: boolean | null;
  mandateRef: string | null;
  mandateVerifiedBy: string | null;
  mandateIssuerSource: string | null;
}

export interface SessionIndex {
  sessionId: string;
  chainHead: string | null;
  entries: SessionIndexEntry[];
}

/** A session receipt's entry for a filed receipt. */
export interface ReceiptAction {
  seq: number;
  receiptHash: string;
  kind: ReceiptKind | string;
  /** The receipt's issuer (an agent DID, or an AP2 receipt's iss). */
  iss: string;
  issuerVerified: boolean;
  action: string;
  result: 'success' | 'error';
  error: string | null;
  /**
   * A3, for entries that name an AP2 mandate (an AP2 receipt's `reference`, an
   * action receipt's `mandateRef`); null otherwise. `referenceVerified`: it
   * matched a mandate that this receipt's issuer (or the handshake) verified in
   * the session; `mandateRef`: that closed-mandate hash; `mandateVerifiedBy`:
   * the agent that verified it; `mandateIssuerSource`: whose trust list it
   * passed (`scope_policy`, `broker`, or `request`: the verifier's own list).
   */
  referenceVerified: boolean | null;
  mandateRef: string | null;
  mandateVerifiedBy: string | null;
  mandateIssuerSource: string | null;
}

/** @deprecated `/interaction/record` is replaced by action receipts (`recordActionReceipt`). */
export interface RecordActionOptions {
  sessionId: string;
  agentId: string;
  action: string;
  details?: Record<string, unknown>;
  consentToken?: string;
}

export interface RecordActionResult {
  recorded: boolean;
  withinScope: boolean;
  actionId: string;
  action: string;
  timestamp: string;
}

// ── closeSession() / getReceipt() ──

export interface ReceiptParticipant {
  agentId: string;
  did?: string;
  agentName: string;
  identityAssurance: string;
  verificationTier?: string;
  /** Who runs the agent and who it acts for (broker SPEC-002). */
  parties?: Parties;
  /** Who it acted for, as of the session's start (broker SPEC-005; receipts since 2026-10-30). */
  principal?: SessionPrincipal;
  /** Its provider, deployer and accountable party, as of the session's start (broker SPEC-005). */
  roles?: AgentRoles;
}

export interface ReceiptConsentToken {
  /** base64url(SHA-256(consent token JWS)) */
  tokenRef: string | null;
  scope: string;
  permissions: string[];
  exclusions: string[];
  authorization: {
    modality: Authorization['modality'];
    /** Hash of the evidence: the human's instruction, or the AP2 mandate (neither is on the receipt). Salted since 2026-10-09 (`ConsentTokenDetail.evidenceSalt`). */
    evidenceHash: string | null;
    /** The AP2 mandates behind 'delegated' / 'verified' (broker B8). */
    mandateRefs: MandateRef[];
  };
  initiatorProof: 'pop' | 'credential' | null;
  initiatorProofAt: string | null;
  /** How strongly it was proven who the initiator acted for, for this token (receipts since 2026-12-31); null on older ones. */
  initiatorPrincipalLevel: PrincipalLevel | null;
  /** When the person authorized this request on Parafé's page (ISO 8601); null when they weren't asked to. */
  authorizedAt: string | null;
  issuedAt: string;
  expiresAt: string;
}

/**
 * A session receipt (v2). `receipt` is the evidence: a compact JWS signed by
 * the broker (ES256). Store or forward that string; the other fields are a
 * read-only view decoded from it.
 */
export interface SessionReceipt {
  formatVersion: 2;
  /** The receipt: compact JWS (typ parafe-session-receipt+jwt). */
  receipt: string;
  receiptId: string;
  sessionId: string;
  handshakeId: string;
  /** The broker's DID (the JWS `iss`). */
  issuer: string;
  issuedAt: string;
  participants: {
    initiator: ReceiptParticipant;
    target: ReceiptParticipant;
  };
  handshake: {
    mutualAuthCompleted: boolean;
    completedAt: string;
    contextHash: string | null;
  };
  consentTokens: ReceiptConsentToken[];
  /** Every receipt filed in the session's index, in order (B6). */
  actions: ReceiptAction[];
  /** The index chain head (entry hash of the last action), or null when none was filed. */
  chainHead: string | null;
  session: {
    startedAt: string;
    closedAt: string;
    closedBy: string | null;
    status: string;
  };
  /** The decoded JWS payload, unmodified. */
  claims: Record<string, unknown>;
}

/** A receipt issued before 2026-09-30 (v1: signed JSON), as `getReceipt()` returns it. */
export interface LegacySessionReceipt {
  formatVersion: 1;
  receiptId: string;
  sessionId: string;
  /** The receipt exactly as issued, with its `signature`. */
  issued: Record<string, unknown>;
}

// ── verifyConsentLocally() ──

export interface VerifyConsentLocalResult {
  valid: boolean;
  scope: string;
  permissions: string[];
  exclusions: string[];
  sessionId: string;
  expiresAt: string;
  expired: boolean;
  /** Initiator agent ID (`sub`). */
  initiatorAgentId?: string;
  /** Target agent DID (`aud`). */
  audience?: string;
  /** Target agent ID (`target_agent_id`). */
  targetAgentId?: string;
  /** cnf.jkt: thumbprint of the key the token is bound to; null for tokens issued before key binding. */
  keyThumbprint: string | null;
  /** How the initiator proved itself when the token was issued. */
  initiatorProof: 'pop' | 'credential' | null;
  tokenId?: string;
  /** Who runs each agent and who it acts for (broker SPEC-002). */
  initiatorParties?: Parties;
  targetParties?: Parties;
  /** Broker SPEC-005: who each agent acts for in this session, and how strongly that is proven. */
  initiatorPrincipal?: SessionPrincipal;
  targetPrincipal?: SessionPrincipal;
  /** Broker SPEC-005: the company that makes each agent, the organization using it, and which of them is responsible for it. */
  initiatorRoles?: AgentRoles;
  targetRoles?: AgentRoles;
}

// ── getPublicKey() / getJwks() ──

export interface BrokerPublicKey {
  publicKey: string;
  algorithm: string;
}

export interface BrokerJwks {
  keys: Array<{ kty: string; kid: string; alg: string; crv?: string; x?: string; y?: string; use?: string; status?: 'active' | 'retired'; [k: string]: unknown }>;
}

// ── verifyReceipt() ──

export interface VerifyReceiptResult {
  valid: boolean;
  signedBy: string | null;
  receiptId: string | null;
  tamperDetected: boolean;
  formatVersion?: 1 | 2;
  /** The verified payload (v2 receipts). */
  claims?: Record<string, unknown>;
  error?: string;
}

// ── revokeAgent() ──

export interface RevokeAgentResult {
  agentId: string;
  status: string;
  revokedAt: string;
}

// ── renewCredential() ──

export interface RotateKeyOptions {
  /** The new key's algorithm. Default P-256 (AP2 receipts need it). */
  keyAlgorithm?: 'Ed25519' | 'P-256';
}

/**
 * Broker SPEC-006: the agent's key was replaced. The old key no longer signs
 * anything valid; the new credential names the new key (`kid`).
 */
export interface RotateKeyResult {
  agentId: string;
  /** The new key as a DID URL (`<agent DID>#keys-N`): sign with this kid. */
  kid: string;
  keyVersion: number;
  /** The retired key's DID URL. Receipts it signed count only with the broker's acknowledgment from before `retiredAt`. */
  retiredKid: string;
  retiredAt: string;
  credential: string;
  credentialSdJwt?: string;
  /** The new key pair (SPKI / PKCS8 DER, base64). The private key is the only copy: save it. */
  publicKey: string;
  privateKey: string;
  issuedAt: string;
  expiresAt: string;
  /** How many of the agent's sessions ended (their consent tokens were bound to the old key). */
  sessionsEnded: number;
  /** When the loaded agent was rotated: whether its credential file now holds the new key. Absent when there is no file. */
  saved?: boolean;
  saveError?: string;
}

export interface RenewCredentialResult {
  agentId: string;
  renewed: boolean;
  previousTier?: string;
  currentTier?: string;
  credential?: string;
  credentialSdJwt?: string;
  /** Why it was renewed: 'tier_changed', 'identity_changed' (e.g. after a claim), 'near_expiry' or 'expired'. */
  reason?: string;
  issuedAt?: string;
  expiresAt?: string;
  message?: string;
  /**
   * After a renewal of the loaded agent's credential: true when the credential
   * file last used by `saveCredentials()` or `loadCredentials()` now holds the new
   * credential (the broker revoked the old one). Absent when there is no file.
   */
  saved?: boolean;
  /** Why the credential file could not be updated (the new credential is still loaded). */
  saveError?: string;
}

// ── updateScopePolicies() ──

export interface UpdateScopePoliciesResult {
  agentId: string;
  scopePolicies: ScopePolicies;
  updatedAt: string;
}

// ── getAgentMetrics() ──

export interface SessionMetrics {
  total: number;
  completed: number;
  expired: number;
  abandoned: number;
  completionRate: number;
}

export interface CounterpartyMetrics {
  totalUnique: number;
  asInitiator: number;
  asTarget: number;
}

export interface HandshakeMetrics {
  total: number;
  successful: number;
  failed: number;
  successRate: number;
}

export interface ScopeMetrics {
  uniqueScopes: string[];
  totalScopesUsed: number;
}

export interface DeniedScopeRequestMetrics {
  total: number;
  last30Days: number;
  byReason: Record<string, number>;
}

export interface ActionMetrics {
  totalRecorded: number;
  avgPerSession: number;
}

export interface AgentMetrics {
  agentId: string;
  computedAt: string;
  tenureDays: number;
  identityAssurance: string;
  sessions: SessionMetrics;
  counterparties: CounterpartyMetrics;
  handshakes: HandshakeMetrics;
  scopes: ScopeMetrics;
  deniedScopeRequests: DeniedScopeRequestMetrics;
  actions: ActionMetrics;
}

// ── AP2 mandates (verifyMandate(), broker A1) ──

/** An AP2 mandate issuer you trust: a Credential Provider or Agent Provider public key. */
export interface Ap2TrustedIssuer {
  /** A public JWK (EC P-256 in AP2). */
  jwk: { kty: string; crv?: string; x?: string; y?: string; kid?: string; [k: string]: unknown };
  kid?: string;
  iss?: string;
  name?: string;
}

/** The AP2 error codes to put in a Checkout or Payment Receipt. */
export type Ap2ErrorCode = 'invalid_credential' | 'unresolved_constraint' | 'invalid_mandate' | 'mandates_not_supported';

/** A receipt `reference` both ways until AP2 settles it: the spec's (sd_hash of the final SD-JWT) and the AP2 SDK's (SHA-256 of the closed mandate JWT). */
export interface Ap2References {
  sdHash: string;
  closedJwt: string;
}

export interface VerifyMandateOptions {
  /** The AP2 mandate as presented: the `~~`-joined Delegate SD-JWT chain. */
  mandate: string;
  /** Record the mandate in this session (the loaded agent must be a participant). */
  sessionId?: string;
  /** The verifying agent, when authenticating with its operator's API key instead of a loaded credential. */
  agentId?: string;
  /** The merchant-signed Checkout JWT, when the checkout mandate doesn't disclose it; for a payment mandate, the checkout it pays. */
  checkoutJwt?: string;
  /** Payment mandate: the expected `transaction_id`, if you don't hold the Checkout JWT. */
  checkoutHash?: string;
  /** Payment mandate: the checkout mandate chain it belongs to (verified too; supplies payment.reference). */
  checkoutMandate?: string;
  expectedAudience?: string;
  expectedNonce?: string;
  /** Issuers you accept, added to the broker's list. */
  trustedIssuers?: Ap2TrustedIssuer[];
  /** For payment.budget and payment.agent_recurrence: minor units spent, earlier uses, last use (Unix seconds). */
  context?: { totalAmount?: number; totalUses?: number; lastUsedAt?: number };
  /** Record the redemption (default true). A second redemption of the same mandate or checkout is refused. */
  redeem?: boolean;
}

export interface MandateAgentMatch {
  agentId: string;
  did: string;
  agentName: string;
  identityAssurance: string;
  verificationTier: string;
  /** The verified domain of the org that runs the agent (broker SPEC-002; was orgDomain). */
  operatorDomain?: string;
  /** In a session: whether the agent holding the mandate's key is your counterparty. */
  isCounterparty?: boolean;
}

export interface MandateRedemption {
  mandateId: string;
  family: 'checkout' | 'payment';
  mandateHash: string;
  transactionRef: string;
  verifierAgentId: string;
  sessionId: string | null;
  redeemedAt: string;
}

export interface VerifyMandateResult {
  valid: boolean;
  family: 'checkout' | 'payment' | null;
  mode: 'human_present' | 'human_not_present' | null;
  /** When invalid: the AP2 error code for your receipt, a more specific reason, and the failed constraints. */
  error?: Ap2ErrorCode;
  reason?: string;
  message?: string;
  violations?: string[];
  /** True when the broker refused a second redemption (reason `already_redeemed`). */
  alreadyRedeemed: boolean;
  references: Ap2References | null;
  /** The redemption key: SHA-256 of the closed mandate JWT. */
  mandateHash: string | null;
  issuer?: { kid?: string; iss?: string; name?: string; jkt: string; source: string | null };
  audience?: string | null;
  nonce?: string | null;
  presentedAt?: string | null;
  checkoutHash?: string | null;
  transactionId?: string | null;
  closedMandate?: Record<string, unknown>;
  openMandates?: Record<string, unknown>[];
  agentKeyThumbprint?: string | null;
  /**
   * Who signed the closed mandate: `issuer` (the trusted issuer itself),
   * `credential_holder` (the holder of a trusted credential, in AP2's User
   * Credential model normally the user) or `open_mandate_key` (an agent).
   */
  closedBy?: 'issuer' | 'credential_holder' | 'open_mandate_key' | null;
  closedByKeyThumbprint?: string | null;
  /** Who signed the first open mandate (the user's limits), in the same terms: `issuer` or `credential_holder`. */
  openedBy?: 'issuer' | 'credential_holder' | null;
  openedByKeyThumbprint?: string | null;
  /** The registered Parafé agent whose key is the mandate's agent key (human not present). */
  agent: MandateAgentMatch | null;
  redemption: MandateRedemption | null;
}

// ── AP2 receipts (signAp2Receipt(), A3) ──

export interface SignAp2ReceiptOptions {
  kind: 'checkout' | 'payment';
  /** The mandate the receipt answers, as presented; or pass `references`. */
  mandate?: string;
  references?: Ap2References;
  /** Which form goes in `reference`. Default 'closed_jwt' (what the AP2 SDK checks); 'sd_hash' for the spec's. */
  referenceForm?: 'closed_jwt' | 'sd_hash';
  /** The receipt's issuer (the merchant or payment processor). Default: the agent's DID. */
  iss?: string;
  /** Default 'Success', or 'Error' when `error` is set. */
  status?: 'Success' | 'Error';
  /** The AP2 error code, e.g. from verifyMandate(): invalid_credential, unresolved_constraint, invalid_mandate. */
  error?: string;
  errorDescription?: string;
  /** Checkout, Success. */
  orderId?: string;
  /** Payment: always. */
  paymentId?: string;
  /** Payment, Success. */
  pspConfirmationId?: string;
  networkConfirmationId?: string;
}

export interface Ap2Receipt {
  /** The receipt JWT (ES256). Return it to the shopping agent. */
  receipt: string;
  kind: 'ap2.checkout_receipt' | 'ap2.payment_receipt';
  reference: string;
  references: Ap2References;
  claims: Record<string, unknown>;
}

// ── Encrypted credential file format ──

export interface EncryptedCredentialFile {
  version: 1;
  algorithm: 'aes-256-gcm';
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}
